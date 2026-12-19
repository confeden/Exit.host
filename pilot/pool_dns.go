package pilot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"time"

	"exit.host/pilot/internal/doh"
	"golang.org/x/net/dns/dnsmessage"
)

var errNoPool = errors.New("no usable signed DNS pool")

func selectPool(answer []byte, question dnsmessage.Question, root ed25519.PublicKey, region string, floor int64, current []byte, now time.Time) ([]byte, error) {
	var msg dnsmessage.Message
	if len(answer) > 16384 || msg.Unpack(answer) != nil || !msg.Response || msg.Truncated ||
		msg.OpCode != 0 || msg.ID != 0 || msg.RCode != dnsmessage.RCodeSuccess ||
		len(msg.Questions) != 1 || msg.Questions[0] != question || len(msg.Answers) > 16 {
		return nil, errNoPool
	}
	var best []byte
	var revision int64
	conflict := false
	for _, rr := range msg.Answers {
		if rr.Header.Name != question.Name || rr.Header.Class != question.Class || rr.Header.Type != dnsmessage.TypeTXT {
			continue
		}
		txt, ok := rr.Body.(*dnsmessage.TXTResource)
		if !ok || len(txt.TXT) > 20 {
			continue
		}
		raw := []byte(strings.Join(txt.TXT, ""))
		d, err := verifyPool(raw, root, region, floor, now)
		if err != nil || d.Revision < revision {
			continue
		}
		if d.Revision == floor && !bytes.Equal(raw, current) {
			// A second signed payload at the installed revision cannot
			// replace it, nor can it suppress an honest mirror update.
			continue
		}
		if d.Revision == revision && !bytes.Equal(raw, best) {
			conflict = true
		}
		if d.Revision > revision {
			best, revision, conflict = raw, d.Revision, false
		}
	}
	if len(best) == 0 || conflict {
		return nil, errNoPool
	}
	return best, nil
}

func dnsPoolOne(ctx context.Context, resolve doh.Resolve, name string, root ed25519.PublicKey, region string, floor int64, current []byte) ([]byte, error) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	// Unlike an ordinary application query, NXDOMAIN or an untrusted TXT
	// cannot answer the operator's signed discovery question. Try the peer.
	return doh.Pair(ctx, func(ctx context.Context, provider int, request []byte) ([]byte, error) {
		answer, err := resolve(ctx, provider, request)
		if err != nil {
			return nil, err
		}
		return selectPool(answer, q, root, region, floor, current, time.Now())
	}, 0, wire)
}

func dnsPool(ctx context.Context, resolve doh.Resolve, root ed25519.PublicKey, region string, floor int64, current []byte) ([]byte, error) {
	if len(root) != ed25519.PublicKeySize || !label.MatchString(region) || floor < 0 {
		return nil, errNoPool
	}
	// A losing provider may finish after the JNI caller releases its inputs.
	root, current = bytes.Clone(root), bytes.Clone(current)
	if region == "community" {
		if raw, err := dnsPoolOne(ctx, resolve, CommunityPoolName, root, region, floor, current); err == nil {
			return raw, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return dnsPoolOne(ctx, resolve, LegacyCommunityPoolName, root, region, floor, current)
	}
	return dnsPoolOne(ctx, resolve, PoolName, root, region, floor, current)
}

// Bootstrap accepts only a higher signed revision under a separately installed
// root. It never uses an expired gateway or untrusted resolver configuration.
func (d Dialer) Bootstrap(ctx context.Context, root []byte, region string, floor, network int64) ([]byte, error) {
	if network == 0 {
		return nil, errNoPool
	}
	return dnsPool(ctx, d.resolver(network), root, region, floor, nil)
}

// RefreshPool is used only by the enrolled Android pilot. Local lab profiles
// use Refresh directly and do not send discovery requests to public DNS.
func (d Dialer) RefreshPool(ctx context.Context, raw, root []byte, region string, floor, network int64, active string) ([]byte, error) {
	current, err := Verify(raw, root, region, floor, time.Now())
	if err != nil {
		return nil, err
	}
	if network == 0 || len(current.Paths) == 0 {
		return nil, errNoPool
	}
	return d.refreshPool(ctx, current, raw, root, network, active, d.resolver(network))
}

func (d Dialer) refreshPool(ctx context.Context, current Directory, raw, root []byte, network int64, active string, resolve doh.Resolve) ([]byte, error) {
	next, err := dnsPool(ctx, resolve, root, current.Region, current.Revision, raw)
	if err == nil {
		if !bytes.Equal(raw, next) {
			return next, nil
		}
		if time.Until(current.Expires) > 6*time.Hour {
			return nil, nil
		}
	}
	return d.refreshMirrors(ctx, current, raw, root, network, active)
}
