package main

import "github.com/SpeedeMiner/Geosite-ru-light/internal/lockcas"

var copyStoreObject = lockcas.CopyStoreObject
var createReviewedArchive = lockcas.CreateReviewedArchive
var fingerprintCommand = lockcas.FingerprintCommand
var fingerprintDataTree = lockcas.FingerprintDataTree
var fingerprintFile = lockcas.FingerprintFile
var ingestReviewedArchive = lockcas.IngestReviewedArchive
var inputLockCommand = lockcas.InputLockCommand
var lockString = lockcas.LockString
var lockedMaterializeCommand = lockcas.LockedMaterializeCommand
var lockedRevision = lockcas.LockedRevision
var materializeReviewedExistingInDir = lockcas.MaterializeReviewedExistingInDir
var openReviewedZIP = lockcas.OpenReviewedZIP

type proposalLock = lockcas.ProposalLock

var restoreReviewedArchive = lockcas.RestoreReviewedArchive
var restoreReviewedStore = lockcas.RestoreReviewedStore
var reviewedStoreSize = lockcas.ReviewedStoreSize
var reviewedTreeCommand = lockcas.ReviewedTreeCommand
var storeDestinationAbsent = lockcas.StoreDestinationAbsent

type storeEntry = lockcas.StoreEntry

var storeJSON = lockcas.StoreJSON
var validateInputLock = lockcas.ValidateInputLock
var verifyReviewedCheckout = lockcas.VerifyReviewedCheckout
var verifyReviewedSnapshot = lockcas.VerifyReviewedSnapshot
