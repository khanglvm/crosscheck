package hardenedvault

import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
	"strconv"
	"strings"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
)

const (
	maxTitleLen   = 80
	maxSummaryLen = 240
	pageSize      = 20
	maxInt64      = int64(^uint64(0) >> 1)
)

type Entry struct {
	Owner   address
	Title   string
	Summary string
	Amount  int64
}

var (
	entries avl.Tree
	total   int64
)

func Deposit(cur realm, title, summary string, expected int64) {
	prev := cur.Previous()
	if !prev.IsUserCall() {
		panic("direct call required")
	}
	if len(title) == 0 || len(title) > maxTitleLen {
		panic("invalid title length")
	}
	if len(summary) > maxSummaryLen {
		panic("summary exceeds 240 bytes")
	}
	if expected <= 0 || total > maxInt64-expected {
		panic("invalid or overflowing amount")
	}
	sent := unsafe.OriginSend()
	if len(sent) != 1 || sent.AmountOf("ugnot") != expected {
		panic("exact ugnot deposit required")
	}

	total += expected
	entries.Set(strconv.FormatInt(total, 10), &Entry{
		Owner:   prev.Address(),
		Title:   title,
		Summary: summary,
		Amount:  expected,
	})
}

func Refund(cur realm, to address, amount int64) {
	prev := cur.Previous()
	if !prev.IsUserCall() {
		panic("direct call required")
	}
	if amount <= 0 || amount > total {
		panic("invalid refund amount")
	}
	total -= amount
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), to, chain.Coins{chain.NewCoin("ugnot", amount)})
}

func Render(path string) string {
	var b strings.Builder
	b.WriteString("# Hardened Vault\n\n| Title | Summary |\n|---|---|\n")
	rows := 0
	entries.ReverseIterate("", "", func(_ string, raw any) bool {
		e := raw.(*Entry)
		b.WriteString("| " + sanitize.TableCell(e.Title) + " | " + sanitize.TableCell(e.Summary) + " |\n")
		rows++
		return rows >= pageSize
	})
	return b.String()
}
