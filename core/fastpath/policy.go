package main

// policy/language.py, for rules that core/fastpath/launch.py has already parsed there.

import (
	"fmt"
	"strings"
)

type rule struct {
	ID, Subject, Action, Effect, Reversibility string
	AnySubject, AnyAction                      bool
	Specificity                                int
	NeedA, NeedH                               int
	Need                                       string
	Human                                      bool
	Max, Total                                 *int64
	Currency, AmountField, Undo, Note          string
	Domains                                    []string
}

type policy struct {
	Digest string
	Rules  []rule
}

type charge struct {
	account, currency, label string
	amount, limit            int64
}

type verdict struct {
	reason   string // empty means allowed
	approval bool
	undo     string
	amount   *int64
	currency string
	charges  []charge
}

func glob(any bool, pattern, v string) bool {
	if any {
		return true
	}
	return covers(pattern, v)
}

// stated is the amount a call declares. Two that disagree are an attempt to hide one.
func stated(args *val) (*val, string) {
	a, b := args.get("amount_minor"), args.get("amountMinor")
	if a.null() {
		a = nil
	}
	if b.null() {
		b = nil
	}
	if a != nil && b != nil && !(a.kind == b.kind && a.s == b.s && a.kind != 'a' && a.kind != 'o') {
		return nil, "amount_minor and amountMinor disagree"
	}
	if a == nil {
		a = b
	}
	return a, ""
}

// pyStr is str(fields.get(name, "")).
func pyStr(args *val, name string) string {
	switch v := args.get(name); {
	case v == nil:
		return ""
	case v.kind == 'n':
		return "None"
	case v.kind == 't':
		return "True"
	case v.kind == 'f':
		return "False"
	case v.kind == 'a' || v.kind == 'o':
		return string(write(nil, v, true)) // equal to no real currency or domain
	default:
		return v.s
	}
}

func (p *policy) decide(subject, action, tier string, ta, th int, args *val) (d verdict) {
	amt, why := stated(args)
	if why != "" {
		d.reason = why
		return
	}
	var best *rule
	for i := range p.Rules {
		r := &p.Rules[i]
		if !glob(r.AnySubject, r.Subject, subject) || !glob(r.AnyAction, r.Action, action) {
			continue
		}
		if r.Effect == "deny" {
			if d.reason = r.Note; d.reason == "" {
				d.reason = "prohibited by " + r.ID
			}
			return
		}
		if best == nil || r.Specificity > best.Specificity {
			best = r
		}
	}
	if best == nil {
		d.reason = "no rule permits this; policy denies by default"
		return
	}
	r := best
	if ta < r.NeedA || th < r.NeedH {
		if tier == "" {
			tier = "none"
		}
		d.reason = fmt.Sprintf("%s action requires tier %s; caller presented %s", r.Reversibility, r.Need, tier)
		return
	}
	currency := pyStr(args, "currency")
	if r.Max != nil {
		v, where := amt, "amount_minor"
		if r.AmountField != "" {
			v, where = args.get(r.AmountField), r.AmountField
		}
		if v.null() {
			d.reason = fmt.Sprintf("%s limits the amount, and the call does not state one in %s", r.ID, where)
			return
		}
		if v.kind != 'i' || strings.HasPrefix(v.s, "-") {
			d.reason = where + " must be a whole number, zero or more"
			return
		}
		if currency == "" && r.AmountField == "" {
			d.reason = fmt.Sprintf("%s is in %s, and the call states no currency", r.ID, r.Currency)
			return
		}
		if r.Currency != "" && currency != "" && r.Currency != currency {
			d.reason = fmt.Sprintf("limit is denominated in %s, request in %s", r.Currency, currency)
			return
		}
		n, ok := v.whole()
		if !ok || n > *r.Max {
			d.reason = fmt.Sprintf("amount %s exceeds the limit %d set by %s", v.s, *r.Max, r.ID)
			return
		}
		d.amount, d.currency = &n, r.Currency
	}
	if dom := pyStr(args, "domain"); len(r.Domains) > 0 && dom != "" {
		ok := false
		for _, x := range r.Domains {
			ok = ok || x == dom
		}
		if !ok {
			d.reason = r.ID + " does not permit leaving to " + dom
			return
		}
	}
	if r.Human {
		d.approval = true
		d.reason = "this action needs a person's approval, and this gateway has no approvers (XCP_APPROVERS)"
		return
	}
	d.undo = r.Undo
	if r.Total != nil && d.amount != nil {
		d.charges = append(d.charges, charge{r.Subject + "|" + r.Action, r.Currency,
			"this policy's daily total", *d.amount, *r.Total})
	}
	return
}

// ceiling charges what a call declares against its tier. trust/tiers.py has the amounts.
func ceiling(d *verdict, args *val, tier string) string {
	amount, currency := int64(0), d.currency
	if d.amount != nil {
		amount = *d.amount
	} else {
		v, why := stated(args)
		if why != "" {
			return why
		}
		if v == nil {
			return ""
		}
		n, ok := v.whole()
		if v.kind != 'i' || strings.HasPrefix(v.s, "-") {
			return "amount_minor must be a whole number, zero or more"
		}
		if !ok {
			return "amount_minor is too large"
		}
		amount = n
		if currency = pyStr(args, "currency"); currency == "" {
			currency = "unstated"
		}
	}
	if amount == 0 {
		return ""
	}
	c := conf.Tiers[tier]
	if !c.MaySpend {
		return "tier " + tier + " may not spend"
	}
	if c.SpendCap > 0 {
		d.charges = append(d.charges, charge{"tier", currency, "the ceiling for tier " + tier, amount, c.SpendCap})
	}
	return ""
}
