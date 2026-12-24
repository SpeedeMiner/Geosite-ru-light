package main

import (
	"bytes"
	"time"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/journal"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/release"
	"errors"
)

const releaseSealName = "release-bundle.sha256sum"
const approvedCrashlyticsBlock = release.ApprovedCrashlyticsBlock

type deliveryEntry = release.DeliveryEntry
type deliveryJob = release.DeliveryJob
type publishHooks struct {
	authorizePublication func(string) error
	recoveryCheck func(string,string)(string,error)
}
type liveReviewPending struct{ reason string }
func (e *liveReviewPending) Error() string { return e.reason }
type upstreamDrift struct{ reason string }
func (e *upstreamDrift) Error() string { return e.reason }

func releaseRules(r rules) formats.Rules { return formats.Rules{Roots:r.roots, Full:r.full, Opaque:r.opaque} }
func releaseRuleMap(m map[string]rules) map[string]formats.Rules {
	out:=make(map[string]formats.Rules,len(m)); for k,v:=range m { out[k]=releaseRules(v) }; return out
}
func fromReleaseRules(r formats.Rules) rules { return rules{roots:r.Roots,full:r.Full,opaque:r.Opaque} }
func fromReleaseRuleMap(m map[string]formats.Rules) map[string]rules {
	out:=make(map[string]rules,len(m)); for k,v:=range m { out[k]=fromReleaseRules(v) }; return out
}

func releaseDeps() release.Deps {
	return release.Deps{
		Decode: formats.Decode,
		DecodeCandidate: formats.DecodeCandidate,
		Differences: formats.Differences,
		Covered: formats.Covered,
		RejectedSubtreeConflict: formats.RejectedSubtreeConflict,
		LoadReviewDecisions: func(path string)(map[string]release.ReviewDecision,error){
			rows,err:=loadReviewDecisions(path); if err!=nil{return nil,err}; out:=make(map[string]release.ReviewDecision,len(rows)); for k,v:=range rows{out[k]=release.ReviewDecision{Status:v.status,Rationale:v.rationale}}; return out,nil
		},
		VerifyReviewedAdditions: func(path string, actual []string, candidate formats.Rules) error { return verifyReviewedAdditions(path,actual,fromReleaseRules(candidate)) },
		PendingReviewRules: func(err error)([]string,bool){ var pending *pendingRUReview; if errors.As(err,&pending){return pending.rules,true}; return nil,false },
		DynamicConflict: func(r formats.Rules) error { return dynamicConflict(fromReleaseRules(r),dynamicRetirement) },
		DynamicLossAllowed: dynamicLossAllowed,
		VerifyNumberedReceipt: verifyNumberedReceipt,
		AuthorizePublication: func(root,bundle string, env map[string]string) error {
			orch,err:=configuredReleaseOrchestrator(root,env); if err!=nil{return err}
			_,_,_,_,err=orch.authorizePublication(bundle,nil); return err
		},
		RecoveryCheck: func(root,bundle,metadata string, env map[string]string)(string,error){
			orch,err:=configuredReleaseOrchestrator(root,env); if err!=nil{return "",err}
			res,err:=orch.recoveryCheck(bundle,metadata,nil); if err!=nil{return "",err}; return common.StringValue(res["release_commit"]),nil
		},
	}
}

func configuredReleaseOrchestrator(root string, env map[string]string) (*journalOrchestrator, error) {
	envSlice := common.EnvSliceFromMap(env)
	ghAPI := func(endpoint string) (map[string]any, error) {
		cmd := exec.Command(resolveReleaseCommand("gh", env), "api", endpoint)
		cmd.Dir, cmd.Env = root, envSlice
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("gh api %s: %w: %s", endpoint, err, strings.TrimSpace(stderr.String()))
		}
		if stdout.Len() == 0 || stdout.Len() > journalMaxFileBytes {
			return nil, fmt.Errorf("invalid JSON document")
		}
		return common.DecodeJSONObject(stdout.Bytes())
	}
	orch, err := journal.NewConfiguredJournalOrchestrator(root, env, journalGitInDir(root), ghAPI)
	if err != nil { return nil, err }
	return &journalOrchestrator{Orchestrator: orch, env: cloneEnvMap(env), ghAPI: ghAPI}, nil
}

func resolveReleaseCommand(name string, env map[string]string) string {
	if filepath.IsAbs(name)||strings.ContainsRune(name,filepath.Separator){return name}
	for _,dir:=range strings.Split(env["PATH"],string(os.PathListSeparator)){if dir==""{continue}; candidate:=filepath.Join(dir,name);if info,err:=os.Stat(candidate);err==nil&&!info.IsDir(){return candidate}}
	return name
}

func checkRelease(paths []string) error { return release.CheckRelease(paths,releaseDeps()) }
func checkLiveRelease(paths []string) error {
	err:=release.CheckLiveRelease(paths,releaseDeps())
	var pending *release.LiveReviewPending
	if errors.As(err,&pending){return &liveReviewPending{reason:pending.Error()}}
	return err
}
func deliveryCommand(args []string) error { return release.DeliveryCommand(args,releaseDeps()) }
func verifyCategoryTransition(old,now map[string]rules,added,lost,changed []string) error { return release.VerifyCategoryTransition(releaseRuleMap(old),releaseRuleMap(now),added,lost,changed,releaseDeps()) }
func verifyRoutingDecisions(ru rules, reviews map[string]reviewDecision) error {
	rows:=make(map[string]release.ReviewDecision,len(reviews)); for k,v:=range reviews{rows[k]=release.ReviewDecision{Status:v.status,Rationale:v.rationale}}
	return release.VerifyRoutingDecisions(releaseRules(ru),rows,releaseDeps())
}
func writeSemanticDelta(path string,old,now map[string]rules)([]string,[]string,[]string,error){return release.WriteSemanticDelta(path,releaseRuleMap(old),releaseRuleMap(now),releaseDeps())}
func writeSemanticDeltaTo(path string,old,now map[string]rules,out interface{Write([]byte)(int,error)})([]string,[]string,[]string,error){return release.WriteSemanticDeltaTo(path,releaseRuleMap(old),releaseRuleMap(now),out,releaseDeps())}
func changedProtectedCategories(old,now map[string]rules) []string{return release.ChangedProtectedCategories(releaseRuleMap(old),releaseRuleMap(now))}
func deliveryManifest(path,sha string)([]deliveryEntry,error){return release.DeliveryManifest(path,sha,releaseDeps())}
func deliveryManifestBytes(raw []byte,sha string)([]deliveryEntry,error){return release.DeliveryManifestBytes(raw,sha,releaseDeps())}
func deliveryJobs(entries []deliveryEntry,repo string)([]deliveryJob,[]deliveryJob,error){return release.DeliveryJobs(entries,repo)}
func deliveryInventory() map[string]bool{return release.DeliveryInventory()}
func deliveryDownload(job deliveryJob)bool{return release.DeliveryDownload(job)}
func deliveryPurge(job deliveryJob)bool{return release.DeliveryPurge(job)}
func deliveryVerify(entries []deliveryEntry,repo,summary string,repair bool,baseline map[string]string,check,purge func(deliveryJob)bool,now func()time.Time,sleep func(time.Duration))error{return release.DeliveryVerify(entries,repo,summary,repair,baseline,check,purge,now,sleep,releaseDeps())}
func deliveryPublish(bundle,root string,env map[string]string)error{return release.DeliveryPublish(bundle,root,env,releaseDeps())}
func deliveryPublishWithHooks(bundle,root string,env map[string]string,hooks publishHooks)error{return release.DeliveryPublishWithHooks(bundle,root,env,release.PublishHooks{AuthorizePublication:hooks.authorizePublication,RecoveryCheck:hooks.recoveryCheck},releaseDeps())}
func releaseBundleNames(folder string)([]string,error){return release.ReleaseBundleNames(folder)}
func releaseStageSeal(root,output,expected string)(string,error){return release.ReleaseStageSeal(root,output,expected)}
