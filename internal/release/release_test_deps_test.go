package release

import (
	"fmt"
	"os"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
)

type pendingRUReview struct{ rules []string }
func (e *pendingRUReview) Error() string { return fmt.Sprintf("%d unreviewed effective new RU rule(s): %s",len(e.rules),strings.Join(e.rules,", ")) }

func init() {
	activeDeps = Deps{
		Decode: formats.Decode,
		DecodeCandidate: formats.DecodeCandidate,
		Differences: formats.Differences,
		Covered: formats.Covered,
		RejectedSubtreeConflict: formats.RejectedSubtreeConflict,
		DynamicConflict: func(formats.Rules) error { return nil },
		DynamicLossAllowed: func(string) bool { return false },
		LoadReviewDecisions: func(path string)(map[string]ReviewDecision,error){
			b,err:=os.ReadFile(path); if err!=nil{return nil,err}; out:=map[string]ReviewDecision{}
			for i,line:=range strings.Split(string(b),"\n") { line=strings.TrimSpace(line); if line==""||strings.HasPrefix(line,"#"){continue}; f:=strings.SplitN(line,"\t",3); if len(f)!=3||!common.IsValidHostname(strings.TrimSpace(f[0]))||strings.TrimSpace(f[2])=="" { return nil,fmt.Errorf("invalid review row %d",i+1) }; out[strings.ToLower(strings.TrimSpace(f[0]))]=ReviewDecision{Status:strings.TrimSpace(f[1]),Rationale:strings.TrimSpace(f[2])} }
			return out,nil
		},
		VerifyReviewedAdditions: func(path string, actual []string, candidate formats.Rules)error{
			b,err:=os.ReadFile(path); if err!=nil{return err}; approved:=map[string]bool{}
			for i,line:=range strings.Split(string(b),"\n") { line=strings.TrimSpace(line); if line==""||strings.HasPrefix(line,"#"){continue}; if !strings.HasPrefix(line,"domain:")&&!strings.HasPrefix(line,"full:"){return fmt.Errorf("invalid approved RU rule at line %d: %s",i+1,line)}; if approved[line]{return fmt.Errorf("duplicate approved rule at line %d: %s",i+1,line)}; approved[line]=true }
			if len(approved)==0{return fmt.Errorf("empty approved RU manifest")}
			seen:=map[string]bool{}; var pending []string
			for _,rule:=range actual { if seen[rule]{return fmt.Errorf("duplicate effective new RU rule %s",rule)}; seen[rule]=true; if !approved[rule] { if !strings.HasPrefix(rule,"domain:")&&!strings.HasPrefix(rule,"full:"){return fmt.Errorf("unsupported new effective RU rule: %q",rule)}; pending=append(pending,rule) } }
			for rule:=range approved { name:=strings.TrimPrefix(strings.TrimPrefix(rule,"domain:"),"full:"); root:=strings.HasPrefix(rule,"domain:"); if !formats.Covered(candidate,name,root){return fmt.Errorf("previously approved RU rule no longer effectively covered: %s",rule)} }
			if len(pending)>0{return &pendingRUReview{rules:pending}}; return nil
		},
		PendingReviewRules: func(err error)([]string,bool){p,ok:=err.(*pendingRUReview);if !ok{return nil,false};return p.rules,true},
	}
}
