package main

import (
	"github.com/SpeedeMiner/Geosite-ru-light/internal/journal"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/release"
	"io"
)

type journalGit = journal.Git
type journalOrchestrator struct {
	*journal.Orchestrator
	env                map[string]string
	ghAPI              func(string) (map[string]any, error)
	verifyDist         func(string, string, string, string, bool, map[string]string) (map[string]int, error)
	deliverySnapshotFn func(map[string]any, string, string) (map[string]any, error)
}

func (o *journalOrchestrator) syncHooks() {
	o.SetApplicationHooks(o.env, o.ghAPI, o.verifyDist)
	o.SetDeliverySnapshotFn(o.deliverySnapshotFn)
}
func (o *journalOrchestrator) RemoteSHA(ref string) (string, bool, error) {
	o.syncHooks()
	return o.Orchestrator.RemoteSHA(ref)
}
func (o *journalOrchestrator) PersistPrepared(record map[string]any, bundle string, activate bool) (string, string, error) {
	o.syncHooks()
	return o.Orchestrator.PersistPrepared(record, bundle, activate)
}
func (o *journalOrchestrator) ApplyActive(tx string) (string, string, error) {
	o.syncHooks()
	return o.Orchestrator.ApplyActive(tx)
}
func (o *journalOrchestrator) CompleteActive(tx, bundle string) (string, error) {
	o.syncHooks()
	return o.Orchestrator.CompleteActive(tx, bundle)
}
func (o *journalOrchestrator) CaptureBaseline(sha, repo string) (map[string]any, error) {
	o.syncHooks()
	return o.Orchestrator.CaptureBaseline(sha, repo)
}
func (o *journalOrchestrator) Blob(commit, path string) ([]byte, error) {
	o.syncHooks()
	return o.Orchestrator.Blob(commit, path)
}
func (o *journalOrchestrator) GitOut(args ...string) (string, error) {
	o.syncHooks()
	return o.Orchestrator.GitOut(args...)
}
func (o *journalOrchestrator) RegularBlob(commit, path string) ([]byte, error) {
	o.syncHooks()
	return o.Orchestrator.RegularBlob(commit, path)
}
func (o *journalOrchestrator) RecoveryCheck(bundle, metadata string, env map[string]string) (map[string]any, error) {
	o.syncHooks()
	return o.Orchestrator.RecoveryCheck(bundle, metadata, env)
}
func (o *journalOrchestrator) AuthorizePublication(bundle string, env map[string]string) (string, string, map[string]any, bool, error) {
	o.syncHooks()
	return o.Orchestrator.AuthorizePublication(bundle, env)
}

const (
	journalMainRef           = journal.JournalMainRef
	journalStateRef          = journal.JournalStateRef
	journalActiveRef         = journal.JournalActiveRef
	journalTransactionPrefix = journal.JournalTransactionPrefix
	journalCompletedPrefix   = journal.JournalCompletedPrefix
	journalReleaseRef        = journal.JournalReleaseRef
	journalRollingRef        = journal.JournalRollingRef
	journalReceiptDir        = journal.JournalReceiptDir
	journalSealName          = journal.JournalSealName
	journalMaxFileBytes      = journal.JournalMaxFileBytes
	journalRecoveryKind      = journal.JournalRecoveryKind
	journalParkingKind       = journal.JournalParkingKind
	journalSeedsPath         = journal.JournalSeedsPath
	journalTrafficPath       = journal.JournalTrafficPath
	journalParkingReg        = journal.JournalParkingReg
	journalStatePath         = journal.JournalStatePath
	journalStateMessage      = journal.JournalStateMessage
	journalStateBot          = journal.JournalStateBot
	journalMaxFile           = journal.JournalMaxFile
	journalMaxBundle         = journal.JournalMaxBundle
	journalLocal             = journal.JournalLocal
	journalApproved          = journal.JournalApproved
	journalUnregistered      = journal.JournalUnregistered
	journalFullLosses        = journal.JournalFullLosses
	journalRegistry          = journal.JournalRegistry
)

var (
	cloneEnvMap                            = journal.CloneEnvMap
	journalMutationPaths                   = journal.JournalMutationPaths
	journalAdmissionSet                    = journal.JournalAdmissionSet
	journalAdmissionInt                    = journal.JournalAdmissionInt
	journalAdmissionPublished              = journal.JournalAdmissionPublished
	journalAdmissionStreak                 = journal.JournalAdmissionStreak
	journalAdmissionRequest                = journal.JournalAdmissionRequest
	journalVerifiedCycle                   = journal.JournalVerifiedCycle
	journalReasonSet                       = journal.JournalReasonSet
	journalCycleReasons                    = journal.JournalCycleReasons
	journalReasonIntersection              = journal.JournalReasonIntersection
	journalPromotionEligibility            = journal.JournalPromotionEligibility
	journalLegacyRow                       = journal.JournalLegacyRow
	journalCollectCyclePublicIPs           = journal.JournalCollectCyclePublicIPs
	journalParkingScopeEvidence            = journal.JournalParkingScopeEvidence
	journalParkingCycleConfirmedExpiration = journal.JournalParkingCycleConfirmedExpiration
	journalMutationRegistry                = journal.JournalMutationRegistry
	journalMutationConflicts               = journal.JournalMutationConflicts
	journalMutationSources                 = journal.JournalMutationSources
	journalReceiptMutation                 = journal.JournalReceiptMutation
	journalBlob                            = journal.JournalBlob
	journalGitCommand                      = journal.JournalGitCommand
	journalGitInDir                        = journal.JournalGitInDir
	journalRemoteError                     = journal.JournalRemoteError
	journalRemoteGit                       = journal.JournalRemoteGit
	journalRemoteRead                      = journal.JournalRemoteRead
	journalStateRead                       = journal.JournalStateRead
	journalStateWrite                      = journal.JournalStateWrite
	journalStateTip                        = journal.JournalStateTip
	journalString                          = journal.JournalString
	journalObject                          = journal.JournalObject
	journalExactFields                     = journal.JournalExactFields
	journalParseJSON                       = journal.JournalParseJSON
	journalCanonicalBytes                  = journal.JournalCanonicalBytes
	journalCanonicalEqual                  = journal.JournalCanonicalEqual
	journalDecodeState                     = journal.JournalDecodeState
	journalManifestMap                     = journal.JournalManifestMap
	journalSHA256                          = journal.JournalSHA256
	journalLogicalDigest                   = journal.JournalLogicalDigest
	journalReceiptHistory                  = journal.JournalReceiptHistory
	journalReceiptTransition               = journal.JournalReceiptTransition
	journalReleaseCommand                  = journal.JournalReleaseCommand
	journalSuccess                         = journal.JournalSuccess
	journalTreeMeta                        = journal.JournalTreeMeta
	journalPosInt                          = journal.JournalPosInt
)

func newDefaultJournalOrchestrator() (*journalOrchestrator, error) {
	o, err := journal.NewDefaultJournalOrchestrator()
	if err != nil {
		return nil, err
	}
	return &journalOrchestrator{Orchestrator: o}, nil
}
func (o *journalOrchestrator) blob(commit, path string) ([]byte, error) {
	o.syncHooks()
	return o.Blob(commit, path)
}
func (o *journalOrchestrator) completedRecord(tx string) (string, map[string]any, map[string]any, error) {
	o.syncHooks()
	return o.CompletedRecord(tx)
}
func (o *journalOrchestrator) observe(record map[string]any, getRef func(string) (any, error)) (string, error) {
	o.syncHooks()
	return o.Orchestrator.Observe(record, getRef)
}
func (o *journalOrchestrator) reconcileReceipts(base string, state map[string]any) (map[string]any, error) {
	o.syncHooks()
	return o.ReconcileReceipts(base, state)
}
func (o *journalOrchestrator) recoverScheduled() (string, error) {
	o.syncHooks()
	return o.RecoverScheduled()
}
func (o *journalOrchestrator) requireIdle() error { o.syncHooks(); return o.RequireIdle() }
func (o *journalOrchestrator) gitOut(args ...string) (string, error) {
	o.syncHooks()
	return o.GitOut(args...)
}
func (o *journalOrchestrator) regularBlob(commit, path string) ([]byte, error) {
	o.syncHooks()
	return o.RegularBlob(commit, path)
}
func (o *journalOrchestrator) captureBaseline(sha, repo string) (map[string]any, error) {
	o.syncHooks()
	return o.CaptureBaseline(sha, repo)
}
func (o *journalOrchestrator) persistPrepared(record map[string]any, bundle string, activate bool) (string, string, error) {
	o.syncHooks()
	return o.PersistPrepared(record, bundle, activate)
}
func (o *journalOrchestrator) applyActive(tx string) (string, string, error) {
	o.syncHooks()
	return o.ApplyActive(tx)
}
func (o *journalOrchestrator) completeActive(tx, bundle string) (string, error) {
	o.syncHooks()
	return o.CompleteActive(tx, bundle)
}
func (o *journalOrchestrator) remoteSHA(ref string) (string, bool, error) {
	o.syncHooks()
	return o.RemoteSHA(ref)
}
func (o *journalOrchestrator) recoveryCheck(bundle, metadata string, env map[string]string) (map[string]any, error) {
	o.syncHooks()
	return o.RecoveryCheck(bundle, metadata, env)
}
func (o *journalOrchestrator) authorizePublication(bundle string, env map[string]string) (string, string, map[string]any, bool, error) {
	o.syncHooks()
	return o.AuthorizePublication(bundle, env)
}

func toJournalParkingRegistry(registry *parkingRegistry) *journal.ParkingRegistry {
	if registry == nil {
		return nil
	}
	out := &journal.ParkingRegistry{Digest: registry.digest, Schema: registry.Schema, Categories: make(map[string]map[string][]journal.ParkingFingerprint, len(registry.Categories))}
	for category, strengths := range registry.Categories {
		groups := make(map[string][]journal.ParkingFingerprint, len(strengths))
		for strength, items := range strengths {
			converted := make([]journal.ParkingFingerprint, len(items))
			for i, item := range items {
				converted[i] = journal.ParkingFingerprint{ID: item.ID}
			}
			groups[strength] = converted
		}
		out.Categories[category] = groups
	}
	return out
}
func journalLifecycleEvidence(mode string, q map[string]any, registry *parkingRegistry) bool {
	return journal.JournalLifecycleEvidence(mode, q, toJournalParkingRegistry(registry))
}

func defaultJournalDeps() journal.Deps {
	return journal.Deps{
		StateCodecCanonical: stateCodecCanonical,
		StateCodecDecode:    stateCodecDecode,
		StateCodecParse:     stateCodecParse,
		ReadParkingRegistry: func(path string) (*journal.ParkingRegistry, error) {
			registry, err := readParkingRegistry(path)
			if err != nil {
				return nil, err
			}
			return toJournalParkingRegistry(registry), nil
		},
		RegistrationPSLSuffix: func(host string) (string, error) {
			psl, err := registrationPSLLoad()
			if err != nil {
				return "", err
			}
			return registrationPSLSuffix(psl.icann, host, true), nil
		},
		PromotionTargetCommand:  func(in io.Reader, out io.Writer, git journal.Git) error { return promotionTargetCommand(in, out, git) },
		StateTransactionCommand: func(in io.Reader, out io.Writer, git journal.Git) error { return stateTransactionCommand(in, out, git) },
	}
}

func init() {
	release.SetDefaultDeps(releaseDeps())
	journal.SetDeps(defaultJournalDeps())
}
