package release

import (
	"io"
	"time"
)

func toInternalMap(src map[string]Rules) map[string]rules { return releaseRuleMap(src) }
func toInternalRule(src Rules) rules { return releaseRules(src) }
func toInternalRules(src []Rules) []rules { out:=make([]rules,len(src)); for i,r:=range src { out[i]=releaseRules(r) }; return out }

type LiveReviewPending = liveReviewPending
type DeliveryEntry = deliveryEntry
type DeliveryJob = deliveryJob
type PublishHooks struct {
	AuthorizePublication func(string) error
	RecoveryCheck func(string, string) (string, error)
}

const ApprovedCrashlyticsBlock = approvedCrashlyticsBlock

func CheckRelease(paths []string, d Deps) error { var err error; _ = runWithDeps(d,func()error{err=checkRelease(paths);return nil}); return err }
func CheckLiveRelease(paths []string, d Deps) error { var err error; _ = runWithDeps(d,func()error{err=checkLiveRelease(paths);return nil}); return err }
func DeliveryCommand(args []string, d Deps) error { var err error; _ = runWithDeps(d,func()error{err=deliveryCommand(args);return nil}); return err }
func VerifyCategoryTransition(old, now map[string]Rules, added, lost, changed []string, d Deps) error { var err error; _=runWithDeps(d,func()error{err=verifyCategoryTransition(toInternalMap(old),toInternalMap(now),added,lost,changed);return nil}); return err }
func VerifyRoutingDecisions(ru Rules, reviews map[string]ReviewDecision, d Deps) error {
	local:=make(map[string]reviewDecision,len(reviews)); for k,v:=range reviews { local[k]=reviewDecision{status:v.Status,rationale:v.Rationale} }
	var err error; _=runWithDeps(d,func()error{err=verifyRoutingDecisions(toInternalRule(ru),local);return nil}); return err
}
func WriteSemanticDelta(path string, old, now map[string]Rules, d Deps) ([]string,[]string,[]string,error) { var a,l,c []string; var err error; _=runWithDeps(d,func()error{a,l,c,err=writeSemanticDelta(path,toInternalMap(old),toInternalMap(now));return nil}); return a,l,c,err }
func WriteSemanticDeltaTo(path string, old, now map[string]Rules, out io.Writer, d Deps) ([]string,[]string,[]string,error) { var a,l,c []string; var err error; _=runWithDeps(d,func()error{a,l,c,err=writeSemanticDeltaTo(path,toInternalMap(old),toInternalMap(now),out);return nil}); return a,l,c,err }
func ChangedProtectedCategories(old, now map[string]Rules) []string { return changedProtectedCategories(toInternalMap(old),toInternalMap(now)) }
func DeliveryManifest(path, expected string, d Deps) ([]DeliveryEntry,error) { var out []deliveryEntry; var err error; _=runWithDeps(d,func()error{out,err=deliveryManifest(path,expected);return nil}); return out,err }
func DeliveryManifestBytes(raw []byte, expected string, d Deps) ([]DeliveryEntry,error) { var out []deliveryEntry; var err error; _=runWithDeps(d,func()error{out,err=deliveryManifestBytes(raw,expected);return nil}); return out,err }
func DeliveryJobs(entries []DeliveryEntry, repo string) ([]DeliveryJob,[]DeliveryJob,error) { return deliveryJobs(entries,repo) }
func DeliveryInventory() map[string]bool { return deliveryInventory() }
func DeliveryDownload(job DeliveryJob) bool { return deliveryDownload(job) }
func DeliveryPurge(job DeliveryJob) bool { return deliveryPurge(job) }
func DeliveryVerify(entries []DeliveryEntry, repo, summary string, repair bool, baseline map[string]string, check,purge func(DeliveryJob)bool, now func()time.Time, sleep func(time.Duration), d Deps) error { var err error; _=runWithDeps(d,func()error{err=deliveryVerify(entries,repo,summary,repair,baseline,check,purge,now,sleep);return nil}); return err }
func DeliveryPublish(bundle, root string, env map[string]string, d Deps) error { var err error; _=runWithDeps(d,func()error{err=deliveryPublish(bundle,root,env);return nil}); return err }
func DeliveryPublishWithHooks(bundle, root string, env map[string]string, hooks PublishHooks, d Deps) error {
	local:=publishHooks{authorizePublication:hooks.AuthorizePublication,recoveryCheck:hooks.RecoveryCheck}
	var err error; _=runWithDeps(d,func()error{err=deliveryPublishWithHooks(bundle,root,env,local);return nil}); return err
}
func ReleaseSealName() string { return releaseSealName }
func ReleaseBundleNames(folder string) ([]string,error) { return releaseBundleNames(folder) }
func ReleaseStageSeal(root, output, expected string) (string,error) { return releaseStageSeal(root,output,expected) }
