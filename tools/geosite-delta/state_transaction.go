package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Logical State and receipt validation remain independent in the caller.
// This transaction owns ref observation, State tip authority and ordinary push.
type stateTransactionRequest struct {
	Base           string  `json:"base"`
	Tip            *string `json:"tip"`
	CheckTip       bool    `json:"check_tip"`
	Changed        bool    `json:"changed"`
	SHA            string  `json:"sha"`
	Data           []byte  `json:"data"`
	ReservedParent string  `json:"reserved_parent"`
}

type stateTransactionSnapshot struct {
	Tip  *string `json:"tip"`
	Data []byte  `json:"data"`
}

func stateSameTip(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func stateTransactionRefs(git journalGit, base string, tip *string, check bool) (*string, error) {
	if !officialOID.MatchString(base) || (tip != nil && !officialOID.MatchString(*tip)) {
		return nil, fmt.Errorf("invalid State transaction identity")
	}
	main, err := journalRemoteRead(git, journalMainRef)
	if err != nil {
		return nil, err
	}
	if main != base {
		return nil, fmt.Errorf("main advanced during run")
	}
	observed, err := journalRemoteRead(git, journalStateRef)
	if err != nil {
		return nil, err
	}
	var actual *string
	if observed != nil {
		s, ok := observed.(string)
		if !ok {
			return nil, fmt.Errorf("invalid State ref")
		}
		actual = &s
	}
	if check && !stateSameTip(actual, tip) {
		return nil, fmt.Errorf("state changed after effective VPN planning")
	}
	return actual, nil
}

func stateTransactionRead(git journalGit, q stateTransactionRequest) (stateTransactionSnapshot, error) {
	tip, err := stateTransactionRefs(git, q.Base, q.Tip, q.CheckTip)
	if err != nil {
		return stateTransactionSnapshot{}, err
	}
	return stateTransactionReadTip(git, q.Base, tip, q.ReservedParent)
}

func stateTransactionReadTip(git journalGit, base string, tip *string, reservedParent string) (stateTransactionSnapshot, error) {
	revision := base
	if tip != nil {
		revision = *tip
		if err := journalStateTip(git, revision); err != nil {
			return stateTransactionSnapshot{}, err
		}
	}
	if reservedParent != "" {
		if tip == nil || !officialOID.MatchString(reservedParent) {
			return stateTransactionSnapshot{}, fmt.Errorf("reservation is not the immediate child of the planned State")
		}
		parent, err := git(nil, nil, 128, "rev-parse", *tip+"^")
		if err != nil {
			return stateTransactionSnapshot{}, err
		}
		if strings.TrimSpace(string(parent)) != reservedParent {
			return stateTransactionSnapshot{}, fmt.Errorf("reservation is not the immediate child of the planned State")
		}
	}
	raw, err := journalStateRead(git, revision, tip != nil)
	return stateTransactionSnapshot{Tip: tip, Data: raw}, err
}

func stateTransactionGuard(git journalGit, base string, tip *string) error {
	main, err := journalRemoteRead(git, journalMainRef)
	if err != nil {
		return err
	}
	actual, err := journalRemoteRead(git, journalStateRef)
	if err != nil {
		return err
	}
	var expected any
	if tip != nil {
		expected = *tip
	}
	if main != base || actual != expected {
		return fmt.Errorf("ref moved before push")
	}
	return nil
}

func stateTransactionPush(git journalGit, q stateTransactionRequest) (*string, error) {
	if !officialOID.MatchString(q.Base) || (q.Tip != nil && !officialOID.MatchString(*q.Tip)) ||
		q.ReservedParent != "" || q.CheckTip || len(q.Data) == 0 || len(q.Data) > journalMaxFile || !liveSHA.MatchString(q.SHA) || fingerprintSHA(q.Data) != q.SHA {
		return nil, fmt.Errorf("invalid prepared State")
	}
	if err := stateTransactionGuard(git, q.Base, q.Tip); err != nil {
		return nil, err
	}
	if !q.Changed {
		return q.Tip, nil
	}
	parent := q.Base
	if q.Tip != nil {
		parent = *q.Tip
	}
	commit, err := journalStateWrite(git, parent, q.SHA, q.Data)
	if err != nil {
		return nil, err
	}
	if err = stateTransactionGuard(git, q.Base, q.Tip); err != nil {
		return nil, err
	}
	if _, err = journalRemoteGit(git, "push", "origin", commit+":"+journalStateRef); err != nil {
		return nil, journalRemoteError("push", err)
	}
	observed, err := journalRemoteRead(git, journalStateRef)
	if err != nil {
		return nil, err
	}
	if observed != commit {
		return nil, fmt.Errorf("state push not visible")
	}
	return &commit, nil
}

func stateTransactionCommand(in io.Reader, out io.Writer, git journalGit) error {
	d := json.NewDecoder(io.LimitReader(in, 2*journalMaxFile+4096))
	d.DisallowUnknownFields()
	var request struct {
		Mode string `json:"mode"`
		stateTransactionRequest
	}
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid State transaction request")
	}
	q := request.stateTransactionRequest
	switch request.Mode {
	case "current":
		if q.Base != "" || q.Tip != nil || q.CheckTip || q.Changed || q.SHA != "" || len(q.Data) != 0 || q.ReservedParent != "" {
			return fmt.Errorf("invalid current State request")
		}
		observed, err := journalRemoteRead(git, journalStateRef)
		if err != nil {
			return err
		}
		var tip *string
		if observed != nil {
			s := observed.(string)
			tip = &s
		}
		if tip == nil {
			return json.NewEncoder(out).Encode(stateTransactionSnapshot{})
		}
		snapshot, err := stateTransactionReadTip(git, "", tip, "")
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(snapshot)
	case "read":
		if q.Changed || q.SHA != "" || len(q.Data) != 0 || (!q.CheckTip && q.Tip != nil) {
			return fmt.Errorf("invalid State read request")
		}
		snapshot, err := stateTransactionRead(git, q)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(snapshot)
	case "push":
		tip, err := stateTransactionPush(git, q)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(tip)
	default:
		return fmt.Errorf("invalid State transaction mode")
	}
}
