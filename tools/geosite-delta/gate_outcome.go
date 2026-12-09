package main

import "errors"

// A diagnostic contract, not a publication receipt or input-byte binding.
type semanticGateOutcome struct {
	Schema int `json:"schema_version"`
	Mode string `json:"mode"`
	Status string `json:"status"`
	ExitCode int `json:"exit_code"`
	Reason string `json:"reason"`
	PendingRules []string `json:"pending_rules"`
	Authorization bool `json:"authorization"`
	Prefix string `json:"-"`
}

func gateOutcome(mode string, err error) semanticGateOutcome {
	out:=semanticGateOutcome{Schema:1,Mode:mode,Status:"passed",PendingRules:[]string{}}
	if err==nil {return out}
	out.Reason=err.Error()
	var drift *liveReviewPending
	var pending *pendingRUReview
	switch {
	case errors.As(err,&drift):
		out.Status="upstream_review_required"
		out.ExitCode=4
		out.Prefix="PENDING_UPSTREAM_DRIFT:"
	case errors.As(err,&pending):
		out.Status="ru_review_required"
		out.ExitCode=3
		out.Prefix="PENDING_RU_REVIEW:"
		out.PendingRules=append(out.PendingRules,pending.rules...)
	default:
		out.Status="rejected"
		out.ExitCode=1
		out.Prefix="ERROR:"
	}
	return out
}
