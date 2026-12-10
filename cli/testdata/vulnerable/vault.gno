package vulnvault

import (
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"strings"
	"time"

	"gno.land/p/nt/avl/v0"
	"gno.land/r/demo/token"
)

type Entry struct {
	Owner   address
	Title   string
	Summary string
	Amount  int64
}

var (
	admin    address
	deployed time.Time
	entries  avl.Tree
	ledger   []Entry
	total    int64
)

// CC-005: Unsafe init() using time.Now(), OriginCaller(), and unguarded tree write.
func init() {
	deployed = time.Now()
	admin = unsafe.OriginCaller()
	entries.Set("genesis", &Entry{Owner: admin, Title: "seed", Amount: 0})
}

// CC-001 (missing cur realm), CC-002 (OriginCaller auth), CC-004 (unchecked OriginSend & SendCoins),
// CC-006 (unbounded title/summary), CC-007 (unchecked coin multiply/add & division).
func DepositAndReward(title, summary string, rate int64, divisor int64) {
	caller := unsafe.OriginCaller()
	if caller != admin {
		panic("not admin")
	}
	sent := unsafe.OriginSend()
	amt := sent.AmountOf("ugnot")
	bonus := amt * rate / divisor
	total += amt + bonus
	entries.Set(title, &Entry{
		Owner:   caller,
		Title:   title,
		Summary: summary,
		Amount:  amt + bonus,
	})
	ledger = append(ledger, Entry{Owner: caller, Title: title, Amount: amt})
	token.Transfer(caller, amt)

	b := banker.NewBanker(banker.BankerTypeRealmSend, unsafe.CurrentRealm())
	b.SendCoins(unsafe.CurrentRealm().Address(), caller, sent)
}

// CC-003 (unbounded avl.Tree.Iterate and package slice range), CC-008 (unescaped markdown interpolation).
func Render(path string) string {
	var b strings.Builder
	b.WriteString("# Vulnerable Vault\n\n| Title | Summary |\n|---|---|\n")
	entries.Iterate("", "", func(key string, val any) bool {
		e := val.(*Entry)
		b.WriteString("| " + e.Title + " | " + e.Summary + " |\n")
		return false
	})
	for _, item := range ledger {
		b.WriteString("- " + item.Title + "\n")
	}
	_ = runtime.ChainHeight()
	return b.String()
}
