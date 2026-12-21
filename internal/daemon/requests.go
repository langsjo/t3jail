package daemon

// Network requests: a process in the guest (t3jail-request) asks the user to
// allow a destination. It connects over vsock; the user answers with
// `t3jail net requests` or `t3jail net allow`.
//
// Protocol, lines both ways: the guest sends "ENTRY\tREASON\n"; the daemon
// replies "pending\n" (or "error: ...\n" and closes), then, once the user
// decides, one of the control.Answer* values and closes. If the entry is
// blocked, already allowed, or the mode allows it anyway, it answers at once
// instead.
// Everything the guest sends is untrusted.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/langsjo/t3jail/internal/control"
	"github.com/langsjo/t3jail/internal/netrules"
	"github.com/langsjo/t3jail/internal/termsafe"
	"golang.org/x/net/publicsuffix"
)

const (
	// Bound what the guest can make the daemon hold and the user read.
	maxPendingRequests = 20
	maxWaiters         = 16 // connections waiting on one request
	maxReasonRunes     = 200
	// A name (at most 253 bytes), a tab and a reason of maxReasonRunes
	// (t3jail-request cuts it to that) fit with room to spare.
	maxRequestLine = 1100
)

const notifyTick = 3 * time.Second

type requestQueue struct {
	mu      sync.Mutex
	pending []*pendingRequest
	// fresh is set when a request arrives after the last notification, at
	// notified.
	fresh    bool
	notified time.Time
}

type pendingRequest struct {
	control.NetRequest
	waiters []chan string
}

// add queues r, or joins the pending request for the same entry. The channel
// receives the answer, or is closed if the waiter is dropped.
func (q *requestQueue) add(r control.NetRequest) (answer <-chan string, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	ch := make(chan string, 1)
	for _, p := range q.pending {
		if p.Entry == r.Entry {
			// A waiter whose process was interrupted is not noticed (the
			// guest half-closes its side right after the request), so drop
			// the oldest rather than refuse new ones.
			if len(p.waiters) >= maxWaiters {
				close(p.waiters[0])
				p.waiters = p.waiters[1:]
			}
			p.waiters = append(p.waiters, ch)
			return ch, nil
		}
	}
	if len(q.pending) >= maxPendingRequests {
		return nil, errors.New("too many pending requests; wait for the user to answer them")
	}
	q.pending = append(q.pending, &pendingRequest{NetRequest: r, waiters: []chan string{ch}})
	q.fresh = true
	return ch, nil
}

func (q *requestQueue) list() []control.NetRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.listLocked()
}

// toNotify returns the pending requests if the user should be told now: some
// arrived since the last notification, or reminder (if not 0) has passed.
func (q *requestQueue) toNotify(now time.Time, reminder time.Duration) []control.NetRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	due := q.fresh || reminder > 0 && now.Sub(q.notified) >= reminder
	q.fresh = false
	if !due || len(q.pending) == 0 {
		return nil
	}
	q.notified = now
	return q.listLocked()
}

func (q *requestQueue) listLocked() []control.NetRequest {
	out := []control.NetRequest{}
	for _, p := range q.pending {
		out = append(out, p.NetRequest)
	}
	return out
}

// answer resolves the pending requests named in answers.
func (q *requestQueue) answer(answers map[string]string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	kept := q.pending[:0]
	for _, p := range q.pending {
		a, ok := answers[p.Entry]
		if !ok {
			kept = append(kept, p)
			continue
		}
		for _, ch := range p.waiters {
			ch <- a
		}
	}
	q.pending = kept
}

// parseRequest validates a request line. Only names can be requested:
// address entries override the block of private and host networks, which an
// agent should not get with one keypress.
func parseRequest(line string) (control.NetRequest, error) {
	entryStr, reason, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
	e, err := netrules.Parse(entryStr)
	if err != nil {
		return control.NetRequest{}, err
	}
	if e.Kind == netrules.KindPrefix {
		return control.NetRequest{}, errors.New("only names can be requested, not addresses")
	}
	if e.Block {
		return control.NetRequest{}, errors.New("only allowing can be requested")
	}
	if e.Level > 0 {
		return control.NetRequest{}, errors.New("only the user can allow a name despite a block")
	}
	// "*.co.uk" or "*.github.io" would cover sites of unrelated owners.
	if _, err := publicsuffix.EffectiveTLDPlusOne(e.Name); e.Kind == netrules.KindWildcard && err != nil {
		return control.NetRequest{}, fmt.Errorf("*.%s is too broad", e.Name)
	}
	reason = strings.TrimSpace(strings.ToValidUTF8(reason, "?"))
	if r := []rune(reason); len(r) > maxReasonRunes {
		reason = string(r[:maxReasonRunes]) + "…"
	}
	return control.NetRequest{Entry: e.String(), Reason: reason, Time: time.Now()}, nil
}

// answerNow returns the answer for an entry that needs no decision, or "".
func (d *Daemon) answerNow(entry string) string {
	// The daemon's own VM is running, so the override applies.
	state, err := d.inst.NetworkMode().Load()
	if err == nil && state.Mode == netrules.Open {
		return control.AnswerOpen
	}
	if a := answerFromLists(readLists(d.inst.NetworkList(), d.inst.EphemeralNetworkList()), entry); a != "" {
		return a
	}
	if err == nil && state.Mode == netrules.Blocklist {
		return control.AnswerNotBlocked
	}
	return ""
}

// answerFromLists answers a request the lists decide: already allowed, or
// blocked with no allow that wins over the block. A wildcard request counts
// as blocked when its own name is.
func answerFromLists(lists []*netrules.List, entry string) string {
	e, err := netrules.Parse(entry)
	if err != nil {
		return ""
	}
	blockLevel := 0
	for _, l := range lists {
		blockLevel = max(blockLevel, l.BlockLevel(e.Name))
	}
	for _, l := range lists {
		if slices.ContainsFunc(l.Entries(), func(a netrules.Entry) bool { return a.Level >= blockLevel && a.Covers(e) }) {
			return control.AnswerAlreadyAllowed
		}
	}
	if blockLevel > 0 {
		return control.AnswerBlocked
	}
	return ""
}

// readLists parses the list files. Missing or unreadable files are left out:
// requests they would decide then go to the user.
func readLists(files ...string) []*netrules.List {
	var lists []*netrules.List
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if list, err := netrules.ParseList(data); err == nil {
			lists = append(lists, list)
		}
	}
	return lists
}

// serveRequests accepts the guest's connections to the request port.
func (d *Daemon) serveRequests(ctx context.Context) error {
	l, err := listenUnix(d.inst.VsockHostSocket(d.abi.VsockRequestPort))
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	go d.notifyLoop(ctx)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go d.handleRequest(ctx, conn)
		}
	}()
	return nil
}

func (d *Daemon) handleRequest(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, maxRequestLine)).ReadString('\n')
	if err != nil {
		if len(line) >= maxRequestLine {
			io.WriteString(conn, "error: request too long\n")
		}
		return
	}
	req, err := parseRequest(line)
	if err == nil {
		if a := d.answerNow(req.Entry); a != "" {
			fmt.Fprintf(conn, "%s\n", a)
			return
		}
	}
	var answer <-chan string
	if err == nil {
		answer, err = d.requests.add(req)
	}
	if err != nil {
		fmt.Fprintf(conn, "error: %v\n", err)
		return
	}
	if _, err := io.WriteString(conn, "pending\n"); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	d.log.Info("network request", "entry", req.Entry, "reason", req.Reason)
	select {
	case a, ok := <-answer:
		if ok {
			fmt.Fprintf(conn, "%s\n", a)
		}
	case <-ctx.Done():
	}
}

// notifyLoop checks every notifyTick whether to show a notification. The
// tick also coalesces a burst of requests into one notification.
func (d *Daemon) notifyLoop(ctx context.Context) {
	tick := time.NewTicker(notifyTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if reqs := d.requests.toNotify(now, d.spec.RequestReminder); reqs != nil {
				go notify(ctx, reqs)
			}
		}
	}
}

// notify shows a desktop notification if notify-send is installed.
func notify(ctx context.Context, reqs []control.NetRequest) {
	path, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var summary, body string
	if len(reqs) == 1 {
		summary = "t3jail: the VM asks to reach " + reqs[0].Entry
		// The body may be rendered as markup.
		body = html.EscapeString(string(termsafe.Escape([]byte(reqs[0].Reason))))
	} else {
		summary = fmt.Sprintf("t3jail: %d network requests pending", len(reqs))
		entries := make([]string, len(reqs))
		for i, r := range reqs {
			entries[i] = r.Entry // validated names: no markup
		}
		body = strings.Join(entries, ", ")
	}
	if body != "" {
		body += "\n\n"
	}
	body += "Answer with: t3jail net requests"
	exec.CommandContext(ctx, path, "--app-name=t3jail", summary, body).Run()
}

func (d *Daemon) listRequests(context.Context, control.Empty) ([]control.NetRequest, error) {
	return d.requests.list(), nil
}

func (d *Daemon) answerRequests(_ context.Context, req control.AnswerNetRequestsRequest) (control.Empty, error) {
	d.requests.answer(req.Answers)
	return control.Empty{}, nil
}
