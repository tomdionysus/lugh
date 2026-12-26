# Active work

What is open, who waits on what, and the decisions that govern it. Finished work goes to `COMPLETED.md` with its date
and test counts.

## Resume here (2026-12-26)

**STOOD DOWN 2026-12-26 19:40Z, by the maintainer's order through the coordinator: start nothing new, no runs, no branches, no design questions,
until the coordinator says work starts again.** Everything is committed; nothing is pushed, since `develop` and `feature/cluster-model` carry
unreleased security fixes.

Ordered since (2026-12-26): when the coordinator says "FORGE MENDED", push everything to both remotes, check with `ls-remote`, then write CLEAR in the
console. Until then push nothing.
- To both: `feature/0.8.1`, `admin-scopes`, `admin-verifier`, `client-key-log`, `cors`, `hosted-ci`, `logout-gate`, `plugin-ui`, whose commits are all on
  a public remote already. `main` and the tags match on both. `deps-update` has three commits of its own to read first.
- Held for the maintainer's answer, asked through the coordinator, since the forge's repository is as public as GitHub's: `develop`, `cluster-model`, the P8
  branches, `crypto-update`, `stack-0160`, `logout-token` and every red branch. Recommended: local until the release, with a bundle as the second copy.

When work starts again:
1. Mend the one red of the last run (below).
2. Build and run the head of `feature/cluster-model` (6cf35a8: items 4, 5 and 7, never compiled), then the reds `reds-a`, `reds-b`, `reds-c`, which did
   not run. Remake `build/model.bundle` first.
3. The hand-over of `lugh/uses` (item 7), not begun. The seam is `HandOver` in Dannan's `cluster/handover.h` (`read_handover`, `answer`): a port and a
   fake, a pass run by `Passes`; the greater step, every slot spent on any side; codes refused while an item is unanswered.
4. `lugh/names` and `lugh/numbers`, then item 7's red.

**The build stop of 2026-12-25 was lifted on 2026-12-26. First work, when it starts again: conform to the stack's new cluster model.** The maintainer's order, through the
coordinator: every project conforms to the new Dannan and Dagda structure, everything else waits behind it, and questions go to the
coordinator, who puts them to the maintainer. The model is Dannan's consolidated design, draft 4g, which Lugh has read and does not object to.
Its rule for one change over several keys (4.7) is not built on until its model passes; Lugh plans no such change.

**Lugh on the model.** One domain, no stored objects, so no object classes and no hold.
- Merged, keeping both: `lugh/scope` (people, groups, memberships, grants, applications, policies, consents).
- Decided: `lugh/uses` (used codes), `lugh/names` (who holds a unique name), `lugh/numbers` (the POSIX counter); the signing key with P8.5.
- Each decided change is meant to touch one key. A rename claims the new name, then frees the old, as two changes.

**Next, in order, on `feature/cluster-model` (local; off `feature/p8-registers` 278c8b9), behind Lugh's own ports with fakes, tests first from the
design's text.** Its design, `TODO/2026-12-26-cluster-model.md` in that worktree, has its own order of work for items 1 and 2:
- Run once each, 2026-12-26: the port to decided keys, a unique value's states, and users, groups and the image on them. e04053a: 160 of 160
  (`Claimed`, `SharedRecords`, `DirectoryImage`, `Directory*`, `Apps*`, `Scopes*`, `Grants*`), no warnings; `model-red` (e818e7b): the seven guards it breaks, and no other.
- 92d47a1 did not compile: one unbraced `if` round an assertion in `directory_claimant_test.cpp`, the only error in the tree; mended in 48ab544. No
  test ran. Nothing after e04053a has a test result yet.
- 28f554e built and run once on mars, 2026-12-26 (`gate/p83-at-run-1.log`): no warnings, 419 of 424. It holds all of `Claimant`, the prefixes, creating
  and renaming without the gate, the marks, the numbers, the lost rename, genesis with random ids, and the retried creation. The five red are
  mended on the head (41677e3), not yet compiled:
  - two were the tests' own faults: references kept past their record, and a name the test took for invalid that was not (41677e3);
  - one tested the old three-step way of giving up a claim, gone since b172196, whose rewritten case replaces it;
  - two were faults in the code: a creation whose reads came back late was committed after its caller had been answered (d151b1c), and a record
    could not be looked up by its marked name (e4b90a8, with `Claimed.ARecordIsLookedUpByItsNameOrItsMarkedOne`).
- **The last run**, on mars, 2026-12-26 18:52Z to 19:48Z: 41677e3 only, stopped before the two reds by the stand-down. No warnings, 438 of 439; the
  five red of 28f554e pass. One new red, not looked into: `SharedApps.AFieldOutOfRangeIsRefused` (`apps_shared_app_test.cpp:147`), which looks for
  the client authentication's byte at 195 of the record and finds another there. To settle: whether the test's offset or the record is wrong.
- Then the dashboard's tests and type check, once at the head, green, and once with `marks-red`'s breaks, red (four new cases in `screens.test.tsx`).
- Then the head (41677e3: renumbering, readiness, claims by version, the five mended), green, and the reds on it, in one job (`build/scratch/reds-run.sh`, `build/model.bundle`, made again on it: `reds-a` 9f09aa4, `reds-b` ed7e8ce), in two builds, whose breaks do not mask one another: `reds-a`, the claimant's guards and the younger account keeping a
  repeated number; `reds-b`, marks, prefixes, numbers, a lost rename, genesis with constant ids, a retried creation made anew. Never merged; the
  old four (`claimant-red`, `marks-red`, `numbers-red`, `rename-red`) are superseded. Expected red:
  - `reds-a`: twelve of `ClaimantTest` (one, `...IsHandedBackFirst`, is now `...IsHandedOver`), `DirectoryImage.ANumberTwoHaveIsTheOlderAccounts`,
    `PosixTest.ANumberTwoRecordsHaveIsShownForTheOlder` and the renumbering cases, for the wrong account;
  - `reds-b`, marks and prefixes:
    `DirectoryImage.APrefixARemovedApiHadServesNoOther`, `AppsTest.PrefixesAreNeverReused`, `AppsTest.AnApiIsMadeWithoutAskingTheOtherNodes`,
    `DirectoryTest.CutOffANameOrAnAddressIsTakenAndNotYetConfirmed`, `DirectoryTest.WhoeverLostTheirNameIsNotEnabledUntilTheyHaveOne`, the three `Marks*`
    route cases, `LdapTest.WhoeverLostANameOrAnAddressIsShownWithoutThem`, `IssuerTest.ALostAddressIsNotClaimed`, and, with both checks taken out of
    `Sessions::_refresh_one`, `SessionsTest.WhoeverLostTheirNameIsSignedOut`, `SessionsTest.RefreshFollowsTheDirectory`, `OAuthRefreshTest.ItEndsWithTheName`;
  - `reds-b`, the rest: the numbers' and the lost rename's lists below, `PosixTest.TheLaterOfTwoWithOneNumberIsGivenAnother`,
    `GenesisTest.EachGenesisARootOfItsOwn`, `GenesisTwice.TwoBegunApartAreTwoRootsInOneDirectory`, and the retried creation's cases.
- The root wires `Claimant` once Dannan's contract 2 has a working `cluster::Registers` (its step 7); until then the port has only its fake: `wake()` at
  the start, on the follower's news and when the node becomes able to decide; `stop()` before the follower's. `Follower::on_change` takes one listener
  and readiness has it, so the root must pass it on. Until it is wired every value stays unconfirmed, and `docs/api.md` there is ahead of the program.
- `caught_up` is still asked for genesis, and stays: genesis has one winner by its own meaning, and a cluster of one always has.
- Reversed on purpose, for COMPLETED.md, since the model says a node cut off makes and changes: `APrefixTakenOnANodeNotYetHeardIsTaken` became
  `AnApiIsMadeWithoutAskingTheOtherNodes`; `CutOffNothingTakesANameOrAnAddress` became `CutOffANameOrAnAddressIsTakenAndNotYetConfirmed`;
  `ANameTakenOnANodeNotYetHeardIsTaken` became `ANameTakenOnANodeNotYetHeardIsBothTheirsUntilDecided`; `OnANodeCutOffNobodyIsMadeAndADisableIsKept` became
  `WhatIsMadeOnANodeCutOffReachesTheOthers`; the `503`s in the three route tests became `202`s.
- Sessions and tokens of a lost name already ended, by the minute's refresh and because every refresh token needs its session. What was written is
  what the log says, and the two tests.
- POSIX numbers (item 2), written, in the head's build: the design's "Numbers". The numbering pass; creation
  without a number; `allocate_numbers` on the pass; `Claimant` runs it after the names, on the same wait and news, and does not wait for a range used up;
  `number_pending` in the API and the dashboard. `Turn`, `LeaseTurn` and the
  counters in the space are gone. Red branch `numbers-red`, expected red: `PosixTest` WhatAnotherNodeDecidedStands,
  ANumberCountedForSomebodyIsTheirs, AnOutcomeNobodyHeardIsFoundOutByTheNextPass, ACounterBehindTheDirectoryIsPassed, ACounterOthersAreMoving,
  ADecidedValueThatCannotBeReadGivesNoNumber, AServiceHasNoNumber, TheBackfill, perhaps NodesNumberingTogetherGiveEachPersonOneNumber (a race);
  `ClaimantTest` ANumberNotDecidedIsTriedAgainThoughEveryNameIsSettled, ARangeUsedUpIsNotWaitedFor.
- The root gives no numbers until contract 2 has a working `cluster::Registers`, as with `Claimant`: with a range set, `POST /api/v1/ldap/posix/allocate`
  answers `409 refused` until then, and `NodeProcessLdapPosix.TheBackfillOnTheRealBinary` is expected red. Neither may be released so.
- For COMPLETED.md when item 2 has run, the cases that went or reversed:
  - reversed, since a record no longer waits for its number: `NumberedWhenMade`; `CutOffNoNumberIsGiven` (the person is now made);
  - gone with the lease and the counter in the space, which nothing takes or writes now: `WithoutTheTurnNobodyIsMade`, `ACountTooFewNodesHoldGivesNoNumber`,
    `ASpaceThatCannotBeReadGivesNoNumber`, `TheSameCountMadeByAnotherNode...`, `ACountAnotherNodeWroteOver...`, `CutOffAfterTheCount...`, the turn counts of
    `ManyAtOnceNeverShare`, `TheCounterIsInTheSpace`, `GoesOnFromTheGreatestCounterThereIs`, all six of `DirectoryLeaseTurn`;
  - gone since a creation spends no number: `ARefusedCreationSpendsNothing`, `StoreFaultsTest.APosixNumberThatCannotBeCountedMakesNoUser`.
- Decided with the lost rename: a live record's claim to a value it has moved on from is replaced at once when another asks (4g: "let go at once"),
  which reverses "a live record's claim is never taken over"; a loser does not go back to a name another live record asks for.
- A lost rename (4g, 3.7) is written, in the head's build: it goes back to the name it had, unless another asks for that
  one, which is handed over at once, the record told first. An address the same; a prefix never changes. Audited as the loss, naming both; the
  record's version changes, since its readers see another name. `ClaimantTest`: ARenameThatLosesGoesBackToTheNameItHad,
  AnAddressThatIsLostGoesBackToTheOneBefore, AnOldNameAnotherAsksForIsLetGoAtOnce, ALoserDoesNotGoBackToANameAnotherAsksFor,
  AClaimItsLiveRecordNeverHeardOfIsHandedOver (was ...IsHandedBackFirst: it waited passes for what the draft now gives at once). Red branch
  `rename-red`: those five.
- Draft 4g answered 2026-12-26: no objection, no conditions (sha256 6cbc000e..., confirmed as the text that counts). Its fifth and sixth
  passes (entries 89-114, bfea9e73...) likewise; Lugh needs no administrators' adapter, its administrators being people in its own merged space. Delivered to the
  coordinator 2026-12-26. Headers: Dannan's e34cf0bb,
  Dagda's 2bd42dd22, now committed; the four points Lugh raised on Dagda's are to be checked against it.
- The renumbering of the later of two live records with one number, as ruled (Standing decisions): written after the head being built, and never
  compiled. The image reads the later one out without its number, which is then in `number_lost`; `number_repeated` is gone. Cases:
  `PosixTest` TheLaterOfTwoWithOneNumberIsGivenAnother, NodesRenumberingTogetherGiveOneNumber, ARenumberingNobodyHeardOfIsFoundOutByTheNextPass,
  ANumberThatCannotBeReplacedStaysTheOlderAccounts. For COMPLETED.md, reversed by the ruling: `ANumberTwoRecordsHaveIsShownForNeither` became
  `...IsShownForTheOlder`, `DirectoryImage.ANumberHeldTwiceIsSaid` became `ANumberTwoHaveIsTheOlderAccounts`. Left: its build, its run and a red.

- Claims by version (4g entry 115) are written on the head, b172196, never compiled: the design's "Unique values" and "Settling claims". A claim says which
  change asked for it, so a node with an older copy frees nothing shown as confirmed. Lugh's own field stamps serve; Dagda's entry versions are not needed.
  - New: `ClaimantTest` ANameTakenBackIsClaimedAnew, ANodeWithAnOlderCopyFreesNothing, AClaimThisNodeCannotReadIsLeftAlone.
  - For COMPLETED.md: `IsGivenUpInThreeSteps`, `AValueBeingGivenUpIsNotCountedOn` and `AClaimGivenUpIsNotTakenForALaterOneToTheSameValue` became
    `AClaimGivenUpIsNotHeldAgain` and `AClaimGivenUpElsewhereIsNotCountedOn`, since the steps they were about are gone;
    `AClaimGivenUpAndStillStandingIsReplacedByAFreshOne` became `...ByALaterOne`.
  - Left: its build and run. `reds-a` breaks its guards too, so its three new cases are expected red there with the claimant's others, and so are the
    readiness cases below, by the old rule. A claim whose version no copy has waits for the operator's act (item 3).
- Readiness (item 4, first part) is written on the head, 379bde7, never compiled: the design's "Readiness". A node cut off is `degraded` and `/ready` says 200;
  `Reach` is Lugh's own form of the node's states. Left: its run, and its red in `reds-a` (the old rule: `AloneItServesAndSaysSo`,
  `WithTooFewOfTheOthersItServesAndSaysHowMany`, `ANodeAloneServesAndIsWholeOnceItHasHeardFromMostOfTheOthers`). For COMPLETED.md, reversed by the
  model's rule 1: `ANodeIsReadyOnlyOnceItHasHeardFromMostOfTheOthers` became the last of those; `BehindSaysByHowMuchAndWhoIsUnheard` became
  `NotWhileBehindANodeItReaches`; `NoAnswerIsNotCaughtUp` became part of `WhatTheStoreReportsOfTheOthers`.
- Draft 4g's seventh pass (entries 115-119, cbe832b1...): no objection, answered 2026-12-26.
- Its eighth to tenth passes (120-131): no objection to any. The last answer is on text f3dba9e4... Settled there: 129, a space of its own for administrators binds only a host that uses the
  store's own marker, so Lugh keeps `lugh/scope`; 131, a rename may be two one-key changes, the new name first, which is Lugh's way.
- **Hold (the coordinator): nothing over several keys or sets is built until it says so**; Lugh has none.

The whole list:
1. Creating and renaming wait for nobody: accepted here, the name confirmed when decided. The loser is kept under a marked name, keeps
   rights and property, cannot sign in until an administrator acts, and its sessions and tokens end.
2. POSIX numbers: the account made at once, its number when decided. The lease becomes a decided change; a new block after a founding again; the counter
   raised from the directory after a set is re-formed; a check for one number given to two people when nodes rejoin.
3. Genesis and creation, in four parts:
   - Written, never compiled (the branch's head): random ids for `root` and `administrators`. `GenesisTest.EachGenesisARootOfItsOwn` is
     new; `GenesisTwice.TwoBegunApartAreOneDirectory` became `TwoBegunApartAreTwoRootsInOneDirectory`, since 3.7 gives a thing made by an
     explicit act a random id and merges nothing by name (for COMPLETED.md). Left: a red branch (the old constant ids; those two red).
   - Written, never compiled (a9eb329): a retried creation carries the same id (3.7), by an optional `Change-Id` on `POST` of users, groups and
     applications; the design's "A retried creation" and `docs/api.md`'s "Creating once" say how it answers. Cases: `ACreation*`, `Creations`,
     `ARegistrationSentAgain*`, `AChangeIdIsOneValueOfSixteenBytes`, `*WhatItWasMadeForIsKeptUntilItIsRemoved`. Left: a red branch, then the one build and
     run with items 2 and 2b. Asked of the component library's session 2026-12-26: a way for the shared client to send the header.
   - With the root's wiring, once Dannan has the found act: `lugh-node init` runs that act, then genesis; it can be run again between the two (it opens the
     keyring there is instead of asking for the state directory to be removed); and `cluster.bootstrap` no longer refuses it.
   - The administrators' seed and a logged break-glass: not begun. One record per administrator under a random id; removal is final (Standing decisions).
   - An operator's act that frees a claim whose version no copy has.
4. A node cut off or waiting: `/ready` (written), and a named answer for each refusal (the design's "What a refusal says"; in progress, below); `no_entry` (the fixed domain has not reached this node) is `unavailable` for merged data and
   "not now" for decided, so 503 by name and never 404; `change_pending` is "try again"; a code whose outcome is not known
   refuses the sign-in and asks for a new one; `recover` without a majority where the data is merged.
   - Written, never compiled, committed as a3ac0d4 (after the head on mars, 41677e3): `core/waits.h` with a name for programs and words for people; `RegisterUses`, `RegisterSpace` and the fakes
     answer by it; the two sign-in steps `no_majority` and `not_known`, the forms for codes, re-authentication in the API; `write_not_made` with `reason` and
     `Retry-After`; LDAP's diagnostics; `begun()`; a number whose outcome is not known is `timed_out`; the client reads 409 `no_majority` as `unavailable`.
     Cases: `WaitsTest`, `WhereverTheAnswerIsLostACodeSaidNotToBeTakenIsNot`, `TheFormSaysWhetherACodeNotSettledMayBeTypedAgain`,
     `ApiFaults.ANamedRefusalSaysWhatItWaitsForAndThatNothingWasDone`, `ApiFaults.ARefusalWithNoNameHasNoReason`, `WaitsTest.APersonIsToldInWords`,
     `AuthenticatorFaultTest` ACodeNotSettledSaysWhetherItMayBeTypedAgain, AnEnrolmentCodeNotSettledEnrolsNobody, ACodeStepThatRunsOutOfTimeIsNotKnown,
     `FactorRoutesTest.ACodeNotSettledOpensNothing`. Docs: api, ldap, signin, architecture, and the design.
   - Left: its build and run (the filter also needs `Waits*`, `Authenticator*`, `Factor*`, `Totp*`, `RegisterUses*`, `Api*`, `Client*`, `Readiness`), and a
     red. For the red: `waits_of` always empty; `unsettled` always `failed`; `taking` as `stepping`; the client without `no_majority`.
   - `recover` without a majority: written, never compiled, committed after a3ac0d4. Cut off or behind, it goes on with what the node holds and warns that
     what it has not heard of still stands. Test `RecoveryFooting.OnlyANodeWithNothingToGoOnRefuses` (filter `Recovery*`); red: `footing_of` answering
     `none` for every refusal. Late data (item 7) should close what the warning tells of: a credential made before the recovery, arriving after it.
5. `If-Held` on merged objects in the API and the dashboard (web standard 1.5); the LDAP Assertion control decided, with `docs/ldap.md`. IN PROGRESS:
   - Decided: `If-Held: <tag>` is optional and checked on this node alone; a tag that is not what it holds, or not one of ours, is `412 lugh.not_held`
     (in place of `changed`); `If-Match` with a tag is `400 invalid`, naming `If-Held`; `If-Match: *` and no header at all ask for no check, and
     `428 if_match_required` goes. Reason: the standard says a merged object never takes a real `If-Match` and no route may force one.
   - Written and committed on the branch's head, never compiled: the server, `lugh::client::ApiClient` (`ApiCall::if_held`), the fuzz harness, the
     docs and the route tests (`ApiRig::held`). New: `UserRoutesTest` IfMatchWithATagIsRefused, AHeldGuardIsAcceptedCutOff,
     AnotherNodesWriteBetweenTheTwoStepsIsNoConflict; `AppRoutesTest.AnUpdateOvertakenIsMadeOverWhatOvertookIt`. For COMPLETED.md, renamed since a guard
     is no longer required: `UpdatesNeedTheCurrentETag` became `AHeldGuardIsCheckedAndNoneIsNeeded`, `UpdatesNeedTheCurrentETagAndKeepWhatNeverChanges`
     became `AHeldGuardIsCheckedAndWhatNeverChangesIsKept`; the client's `428` case went with the status. Left: its build and run (filter
     `*Routes*:Api*:Client*`), the fuzz target's build, and a red: `if_held` passing a tag in `If-Match` and never reading `If-Held`; the application's
     update answering its first conflict; the disable guarded by the first step's version.
   - Decided with it: a caller who sent no guard is never told that another node wrote in between. An application's update is read and made again, since
     replacing it from a stale read would undo the other node's fields; a user's update that also disables makes its second step without a guard, since
     the first has met it and half the change stands.
   - Open: the LDAP Assertion control is still checked on this node alone (`docs/ldap.md` says so); an outside protocol's condition is to be decided.
   - The dashboard after: the library it uses sends `If-Match`, and the one that sends the held guard is tir-admin-ui 0.1.8, not
     yet tagged. Both ship in one release, so the branch may stand between them.
   - Then: `Tir-Spread` and `"spread"` in the body in place of `202` and `"settled": false` (standard 1.5); it comes with Dannan's admin kit, so it waits
     for the kit.
   - The red for items 4 and 5 is committed, never compiled: `reds-c` (eea26d7, off the head 36b5193), its breaks marked `RED` in seven files. Expected
     red: the cases named under items 4 and 5, `ApiFaults` and LDAP cases that name a refusal, and every route case whose `If-Held` is wrong. Next on the
     cluster, after the run on mars: 36b5193 green with items 4 and 5's filters, then `reds-c`.
6. A clock port with its bound, and a check of the records' own field stamps at a merge (`directory/stamps.h`). Read, nothing written:
   - The draft (3.11, 4.10): the clock never refuses a write; a host is handed the corrected time, its bound, and whether this node is inside it (yes, no,
     not known); a write stamped beyond the bound does not win by its stamp and reaches the host marked `clock_out_of_bounds`, on each version of a
     keep-both key at a read. Whether it is beyond is judged from the heads and the list, never from the merging node's clock.
   - Decided 2026-12-26: no new port. Every stamp is made from the injected `WallClock` (`unix_us()`), so the root gives those classes one whose time is the
     corrected time of Dannan's `cluster::Clock::time()` (contract 2, `cluster/cluster.h`). Reason: no record needs the bound or whether the node is inside
     it, and Dannan itself tells the operator. Left: that adapter in the root, with contract 2.
   - Asked of the coordinator 2026-12-26: how a read shows the mark, since Dagda's version 10 header (2bd42dd22) has none on a version, and whether it is
     the same on every node. The merge check waits for the answer.
   - To settle with it: how a marked version merges with the others. The mark is the version's, the stamps are each field's, so a marked version also
     holds sound fields. Proposed: the unmarked versions are merged first; a marked one's field stamped past all of theirs does not win; a removal, a
     withdrawal and a raised mark stand whatever their stamps, being the safe side; what is dropped is logged. Every node must reach equal bytes.
7. Late data: rules for memberships, grants, policies and consents; recovery codes refused while a hand-over is unanswered, then its items answered.
   The rules are decided (2026-12-26). The two faults below are mended and the design's "Late data" and "The clock" written, on the branch's head after
   36b5193, never compiled (filter `MarkedSets*:SharedAccess*:SharedApps*`). New: `MarkedSets.AWithdrawalStandsAgainstANodeAwayForAnyTime`,
   `SharedApps.ASecretMadeApartAfterTheOneForgottenStands`. Red, to be made: `set` dropping old withdrawals again; the merge not reading `forgotten`.
   Written too, never compiled (6cf35a8, filter `LateKeeper*:Claimant*`): the port `LateData`, its fake `MemoryLate`, the component `LateKeeper`, and
   `Passes` (`lugh/core/passes.h`), the loop taken out of `Claimant` so that both share it (`passes_over`; `wake` and `stop` are on it now). Its red, to
   be made: a membership kept below the frontier too; the batch taken after a failed step; `no_entry` batches read. Not wired: the root's adapter
   over Dagda's port waits on the pin. Next: the hand-over of `lugh/uses`.
   - The seam is Dagda's `LateDataPort` (version 10 header, 2bd42dd22): a batch, its keys each with a standing (`unseen`, `seen_and_removed`,
     `below_frontier`: removed and forgotten, or never seen), `keep_as_written(token, key, below_frontier_too)`, then `answer(take)` for the whole batch.
   - Every key of `lugh/scope` is kept as written, below the frontier too, but for a membership's value. People, groups and applications are never
     removed from the store (`removed_at` stays and wins); a policy is never removed; a grant or a consent is removed only with its group or person,
     whose id is never used again, so one that comes back is read by nobody.
   - A membership below the frontier is left out, logged and audited, so an administrator can add it again: it gives rights, and cannot be told from one
     taken away. A brought removal of one is kept, being the safe side.
   - **Two faults found on the way, in what the records forget after `kRemembered` (30 days); a node away for longer brings them back:** a withdrawn
     element of a `MarkedSet` (a redirect address, a scope granted, a role), and a rotated client secret, which would work again.
     - `MarkedSet` forgets nothing: it grows only by the different elements it ever had. Reverses the P8.4 design;
       `MarkedSets.AWithdrawalIsForgottenOnlyAfterItsTime` became its opposite, `...StandsAgainstANodeAwayForAnyTime` (for COMPLETED.md).
     - `SharedApp::secrets` keeps when each was made, and the record a stamp `forgotten`, the latest `made` of those it dropped. At a merge a secret only
       one side has stands only if it was made after the other side's `forgotten`. Not kept for ever, since a program may rotate daily.
       `SharedApps.AnExpiredSecretIsRememberedSoThatNoNodeBringsItBack` has the case after its time.
   - Then: a port with a fake (batches, keys, keep, answer, news), and one component beside `Claimant` that goes through the batches of `lugh/scope`; a
     fault leaves the batch for the next pass. Another `why` that is not a space's keys (`no_entry`, `after_end`) is logged for the operator.
   - Decided registers come by Dannan's `HandOver` (`cluster/handover.h`): the host writes what it keeps by an ordinary change, then answers the item. For
     `lugh/uses`: codes refused while unanswered; the later step, and a slot spent on either side stays spent. `lugh/names`, `lugh/numbers`: to work out.
   - Credentials (passwords, factors, app passwords, links) are in the sealed store until P8.5, and their rules wait for it.
   - Order now: `lugh/uses`; then names and numbers; then the red.
   - Draft 4g pass 11 answered on dac7293271f004d0 (132-134), no objection. By 134 a hand-over puts what several members bring in order, later
     formation and then higher ballot; the first is still not known to be decided. By 132 the old administrators, in the sealed store, stop the seed.
   - CORS and this branch: whichever merges second allows `Change-Id` and `If-Held` in the preflight, with its test (agreed with Tir Admin).
   - The forge takes no pushes until the coordinator says; GitHub is the copy to rely on.
8. The upgrade notes: every node stopped, the new build on all, all start and wait, the act is run; a removal on a waiting node stays there; the old build
   cannot read a store after the new one's first write.

Its design is committed there. **The branch stays local until the release that carries P0** (the coordinator, 2026-12-26): it holds P0's unreleased
security fixes, and an unreleased fix is not pushed to a public remote. That wins over "Feature branches free". Merges to `develop`, tags and
releases need the maintainer's yes.
The draft on two directories meeting, in this worktree, is overtaken: clusters never merge.

**Decided in that design, 2026-12-26:**
- No commit is begun once its caller has been answered: the caller was told to ask again, so a late one would be made twice.
- A record is found by its marked name as well as its own, since that is its name in LDAP. Whoever lost a name still cannot sign in by either.
- Genesis is not a seed taken from settings (4g entry 128): it is an operator's act, in one commit, with random ids; "genesis" is its mark, never removed.
- A claim is `<id>/<stamp of the change that asked>`, with no random mark: the draft says so, and a claim that has been passed can then never be counted on,
  which removes the `leaving` set and a round of writes to the other record.
- A node behind nobody it reaches is degraded, not "not ready", since a node must not be unworkable because it is alone; one behind a node it reaches
  is not ready, since that other node answers better. Dagda 0.9 tells only of changes of `caught_up`, so a node behind one that then leaves stays
  not ready until it is caught up; version 10's states end that.
- Enabling a person whose name is lost is refused, saying who has what: they could still not sign in, and a success would say they can. Disabling them
  is not refused, and lasts once they have a name again.
- A record is made without its POSIX number, which a later pass gives; no creation asks for the gate any more.
- Whether a number is repeated is said on the record itself when it is read out, as an application's fault is, so that LDAP needs no second question
  whose answer could be of another moment.
- A claim of a live record is not taken over while the record has the value. Once it has moved on, the value goes at once to another that asks (draft
  4g), if this node's copy is later than the claim.
- A retry while the first attempt is still being made on that node is `503 timed_out`: not `409 duplicate`, the name being held by the caller's own first
  request, nor `unavailable`, which clients read as not made. A `Change-Id` given twice is `400`: which was meant cannot be known.
- A named refusal travels as an `unavailable` whose whole message is one of the model's names (`core/waits.h`), since `Outcome` is the stack's type and has
  no field for it; any other message stays in the log. `no_majority` is 409, the rest 503 with `reason`.
- A node with no head, or no view loaded, is `arriving`, not `not_founded`: it cannot tell a directory nobody made from one it has not found yet.
  `not_founded` is for a view that was read and has no beginning.
- A node not caught up says `no_majority` when at least half the nodes, itself counted, were unheard, else `not_caught_up`: only the first is about reach.
- A person (the console, LDAP's diagnostic, `message`) reads words, a program the name in `reason`.
- `no_majority` carries no `Retry-After`, since a majority does not come back by the clock; the other refusals say 1 second, as `busy` does.
- An outcome that is not known is `timed_out`, never `unavailable` or `failed`: callers read `unavailable` as not made. A code whose use is not known
  lets nobody in, is not counted as wrong, and another is asked for.
- Only the store's own "not known" makes a use of a code not known, since its contract says any other change not made never landed. `no_majority` is
  named only when at least half the nodes were silent; another cause goes unnamed.
- A code not settled has two sign-in steps of its own, `no_majority` and `not_known`, not `failed`: the person has to be told whether the same code may
  be typed again. Neither counts as a wrong code, and both are 503.
- The marked name is worked out from the record and never written, so losing a name rewrites nothing.
- Settling a claim does not change the record's version, so it never refuses the edit that follows a creation. Losing a name does.
- Numbering a record does not change its version either, for the same reason: the number comes a moment after the creation, by nobody's edit. It does
  move `updated_at` and LDAP's `modifyTimestamp`, as before: the entry LDAP shows has changed, and a client that looks for changes must find it.
- A counter that names this record, but stands behind a number somebody in the directory has, is not believed: after a set re-formed with a loss
  that number may be another's. The record is counted for again.
- Only a loss is audited, since it takes something from somebody; a claim written or given up is bookkeeping, and `Changes` skips the entry.
- `Claimant` waits 1 second after a pass that left something, then twice as long each time up to 30, and news cuts the wait short: a node cut off for
  hours asks seldom, and a new name is settled at once.
- A claim that stands and that its record has given up for good is replaced by compare-and-set, whoever wants the value: left alone, it would
  keep the value from everybody.
- An api whose prefix this node knows another api has, a removed one included, is not served even before its own loss is written: tokens for the
  prefix would otherwise be made for two apis.
- The API shows the state of a claim as named values in `marks`, an array on each user, group and application, empty when there is nothing to say:
  `name_unconfirmed`, `name_lost`, `email_unconfirmed`, `email_lost`, `prefix_unconfirmed`, `prefix_lost`. The model asks for named values, and an
  array takes `number_pending` later without another field. Marks are not part of the version.
- A lost address is left out of LDAP's `mail` and of the `email` claim: mail, or an account matched by it, would go to the wrong person. The API still
  shows it to an administrator, with `email_lost`.
- Which POSIX number a record has is decided once, under a key of the record's own, and only then written into it. Every node sets out to number
  a new record at the same moment, so a number that went to the latest writer would change after LDAP had shown it. The counter names the record
  it last gave a number to, so the other nodes take that number up and do not spend one each.
- The dashboard offers no Enable or Disable for a person whose name is lost, and neither offers nor sends back a lost value: Lugh refuses the one, and
  the other would be refused as taken. An application shows its `fault` where it has one, and its marks otherwise.
- An api's prefix is never given again, so a removed api's claim to it stands and a newcomer loses, where a removed person's name is taken over: grants
  and tokens for the old prefix may still be about. An api removed before its prefix was decided is settled all the same.

**Answered by the coordinator, 2026-12-26:**
- P8.3's joint run on Dagda fb3c4dea3 and the build ahead on 6c77b6dac are dropped. Lugh tests on the first conforming commits.
- The first headers are out, declarations only: Dannan's contract 2 (`feature/contract-2` 875d1233, `dannan/cluster/`) and Dagda's (`feature/cluster-contract`
  6ed22b571, `dagda/context_v10.h`). Corrections go to the coordinator until Dannan's step 7. `Registers` fits Lugh's `Decided` port as it is, with a
  compare by value or by place; `reason.h` and `founding.h` have nothing to correct. Sent on `context_v10.h`, 2026-12-26, and unanswered: no way to list a
  late batch's keys; `no_entry` is not among the reasons; how a fixed domain is declared and found; whether a domain may have no object class.
  The coordinator has passed these to Dagda, with the per-item answer, and `no_entry` to Dannan as well.
- Not there yet: Dagda's open naming of merge kinds (its step 6) and decided spaces (its step 10).
- Dagda installs `dagda_test_fixtures`: `dagda::test::SimStore` (a store on each of Dannan's simulated nodes: time stepped, links cut, restarts with or
  without state) and `dagda::test::Cluster` (real nodes on loopback, one process); its `docs/guide/simulation.md`. Each serves a v10 noun from the
  step that builds it; Lugh's fake ports until then.

**Decided by the maintainer, relayed by the coordinator, 2026-12-26:**
- The 4f line replaces Dannan 0.16.0 and Dagda 0.9.0 as releases, and P0 ships with the conforming work in one Lugh release. Where this file or a
  design still waits on those two tags, it waits on the first releases of the 4f line instead.
- A member that was cut off while a fixed domain was first declared refuses by name in it.
- Break-glass, "Removal stops it": a node's settings never let in a token, credential or administrator that its copy of the directory shows as
  removed; an operator who needs one puts a new one in the file. A node cut off honours its setting until the removal reaches it. Lugh seeds no
  administrator from settings; its break-glass is `lugh-node recover`, and the rule binds whatever item 3 adds.
- Dagda, same day: a register space founded by a released Dagda (to 0.8.6) is later-write-wins. Always name the rule when opening one: on 0.9.0 a space
  founded on the defaults is keep-both, an old one opened on them later-write-wins. Lugh is to name keep-both when it opens `lugh/scope`; nothing in
  its code names a rule yet. No released Lugh founded such a space.

Still to ask: an export and restore from 0.8.1's sealed store (there is none; no live directory is known), and what P8.5's sign-in costs on a cut-off node.

**Where the branches stand** (beside `feature/cluster-model`; each clean):

| Branch | At | State |
|---|---|---|
| `feature/crypto-update` (P0) | 6ac592b | Whole; its suite passed on Dannan 0.15.0. Private until released |
| `feature/stack-0160` | 3b63abd | The build ahead. **No result**: its run was cut off by the stop |
| `feature/p8-directory`, `-numbers`, `-three-nodes`, `-root` | e2d8835, 1c5f2ae, a82e96b, a18c304 | P8.3, each merged into the next. 1187 passed and 9 failed at 00c33d5; causes below |
| `feature/p8-access` | 2a4a955 | P8.4: unit tests passed; three-node cases and process tests not run |
| `feature/p8-registers` | 278c8b9 | P8.6 part A: unit tests passed. The base of the conforming work |
| `feature/admin-verifier` | 902ce5f, dc643b6 | Passed; into `develop` after Dannan's tag |

- **The joint run has no result.** Its result file, like the build ahead's, ends "done" only because the stop killed it.
- The nine: seven or eight were Dagda's (a read just after a founding answered from the genesis view; mended in its fb3c4dea3). Ours were mended at
  b36cc04 and never run. `DirectoryFounding.*` (a82e96b) is compiled and never run. The cut-off case has not been seen red for its own reason.
  The founding cases and the `caught_up` gate they test change with the model, so each is judged again in the new design.
- One case is still owed once: `SystemRootsTest.KeysAreReadWhenTheyHoldTheIssuersRoot` at `trust-red-bundle` (b0e14a6, throwaway), so that it is red at its own
  assertion; its failure lines go to the coordinator.
- When P0 is repinned, look at every lease answer Lugh reads (Dagda's contract version 9). The order for the services' apis is in the upgrade notes (a01bc8f).
- When P8.3 is whole, record its renamed and dropped test cases in `COMPLETED.md`, with the reasons in its design's section 7.

The console trial was ended by the maintainer on 2026-12-26. Lugh's issuer is stopped, and its data and scripts are removed from the build node.

On `develop` and in no release: CORS, the plugin's new shape, the logout token's check, the services' admin scopes. Which release carries CORS
needs the maintainer's yes. Waiting on the maintainer: signing the amd64 packages, and stopping the unused 0.6.0 trial on one build node.

**Decided by the maintainer, 2026-12-24 (two interactive rounds); this replaces what is said below about starting one node:**
- **No single live directory. The directory waits for the cluster.** Asked to start one temporary node by the written
  plan, the maintainer asked "Why isn't it a cluster with persistence, as designed?" and, told that the clustered
  directory (state in Dagda, sign-on at any node: P8.3 to P8.6) is not built and waits behind the post-quantum update,
  chose "Wait for the cluster". So nothing is started on the live nodes now: no proxy change, no keyring, the package
  stays installed and disabled. After the post-quantum release, P8.3 to P8.6 are built and the directory starts once,
  on every node, and nobody enrols twice. The private start plan is kept for what carries over (TLS ended at the proxy,
  the renewal hook, the keyring by the maintainer's own hand, the outside tests). The DNS record for the issuer's name
  they said to add now; whether it is held until the cluster is the coordinator's call, which was told.
- **Lugh adds CORS** ("Add CORS", in place of a proxy rule or a shared host): for the OAuth endpoints a page calls
  (token, revocation, userinfo, discovery, keys), allowed for "Registered apps' origins": the origin of each redirect
  URI of an enabled application of kind `spa`. No list in the configuration. This replaces the decision below that no
  CORS is written ahead of Dannan 0.16.0, for these endpoints; the API's CORS still comes with the admin kit. It lands
  on `develop` with tests first; with no live node on the 0.8 line it needs no 0.8.x release of its own.
- **The live admin console waits for the clustered directory** (the maintainer to Tir Admin, 2026-12-24, relayed by it): it is not
  installed until Lugh's directory runs on the cluster and signs people on. It needs the token endpoint's CORS (on `develop`) and
  one registration, made when the directory is live: kind `spa`, its redirect at `/signed-on`, its post-logout at `/`.
  P8.5 waits for Dagda's follower-lag fix (0.10.0, below), so the console does too; Tir Admin was told. Its trial of the
  sign-on against `develop`'s code passed 11 of 11 in Chromium (2026-12-24): password and passkey, exchange and refresh
  across origins, silent sign-on after a reload, an ended session, logout with return; another origin's preflight got
  403. Untried: Firefox, WebKit, a step-up.
- **Lir's and Aonbharr's admin scopes can be granted** (on `develop` since 2026-12-24, `COMPLETED.md`). Tir Admin found that Lugh
  refuses `lir:admin`: under `lir` only topic scopes were taken, and under `aonbharr` only path scopes, so neither
  service's admin API could be used with a token of Lugh's. Decided: under those two prefixes Lugh also takes the
  names the web and API standard rules for every service, `read`, `admin` and `<area>.write`, as application scopes, so
  only once an api has the prefix. A topic or path scope always has a second colon, so the two cannot be confused, and
  any other name stays refused, which still catches a mistyped topic scope. The client library's parsers skip these
  names instead of reporting them malformed. With that, no prefix is left whose scopes can never be granted, so
  registration needs no new refusal.
- Order now: P0 (the post-quantum update), then P8.3 to P8.6 rise, since the live directory waits on them; beside them
  the verifier for the admin kit, Lugh's plugin on `tir-admin-ui` 0.1.7 (Tir Admin, 2026-12-24: add `lugh:read` and
  `lugh:admin`, keep Lugh's own names; Overview and the Dannan sections come with the branch on Dannan's `develop`; the
  console sends plain bearer tokens), and CORS. Services test sign-on against an issuer on the build nodes meanwhile.
- **The test issuer on the build nodes** (the coordinator, 2026-12-24) is down since its node went away on 2026-12-24 (the node is back; it is started by hand), for the other services' sign-on tests: the
  released 0.8.1, so without CORS or the logout helper until a release has them. Startable on any of the four (none
  preferred; it may vanish and its users must cope), each with its own data and issuer name; test data only, no RSA. A
  resident service with a board note and no claim; anyone may stop it; a load test of it takes a claim. Its registrar
  client holds every scope of Lugh's but `lugh:keys.write`, so registering takes no browser. Untried: its start on the
  other three nodes, and a person's sign-in to an application registered on it. When a release carries CORS, move it there.
- **No job of Lugh's may need one build node, and none runs in a container** (the maintainer, 2026-12-24, asked by the
  coordinator: "Move the gate off Docker"; on the standing word that the cluster's dependencies are installed
  everywhere and tallied). No container runtime goes on the other three nodes. The 0.8 line's builds (the dependency
  gate, the CORS build, the logout-token gate) move to a private prefix holding the stack at Lugh's pins, the same at
  one path on all four nodes. Decided, with the reason: the prefix is the released packages themselves (Dannan 0.14.2,
  Dagda 0.8.2, Lir 0.2.1, development and runtime, seven files checked by SHA-256) unpacked, not the three built again
  from their tags: their CMake configurations find themselves by their own place, so they work unpacked; it is what
  the release is built against, byte for byte, and it costs no cores. Boost is the stack's own, already a system
  package on the nodes; everything else is the node's Debian, the same release the container was. Lugh is configured
  with the prefix first in `CMAKE_PREFIX_PATH`. Node is the cluster's own on every node (24; the coordinator: use it, install
  no distribution `nodejs`), so the web half is gated on a newer Node than hosted CI's and the package build's 20, which
  those two still cover. A package found missing on one node goes on all four, inside a claim, its name to the
  coordinator. The prefix is on all four nodes since 2026-12-24 and its path is with the coordinator; the
  three gates have run on it and passed. What is lost against the container is a clean system, which the package build and
  its install test still give a release.
- The verifier's design, settled while reading the port (2026-12-24): `lugh::client::AdminVerifier`, constructed from a
  `const Verifier&` and the service's name alone, since at Lugh a service's audience and its scopes' prefix are both
  its `scope_prefix`. `Verifier` gains `resolve_access`, which answers a typed refusal (`why`, and `no_keys` when
  the issuer is trusted and the verifier holds no key of its, read or not), so "cannot say yet" is never told from a refusal's text; a
  kid the issuer's keys do not hold stays a refusal (401) and still cues the key source. `acr` and `auth_time` are read
  from the claims, absent when of the wrong type. Its test file joins `lugh_tests` when the node builds on Dannan
  0.16.0; ahead of that it is compiled by a scratch project outside the repository against the installed prefix
  (`find_package(lugh)`, as a consumer does), because the tests are built only with the node.
- The verifier's state (2026-12-24): written on `feature/admin-verifier` (off `feature/crypto-update`), tests first
  (b97df60: 13 tests in `client_admin_verifier_test.cpp`, one for `resolve_access` in `client_verifier_test.cpp`), then
  the class, `Verifier::resolve_access` and `docs/admin-verifier.md` (63af081), `docs/client.md` pointing at it (458ac06), then the `CHANGELOG.md` entry and
  `LUGH_DANNAN_REF` at 0.16.0 (d71d9ad: Dannan's develop says 0.16.0 and its package is found by minor; the node's Dagda
  pin follows with Dagda 0.10.0, so until then the branch builds the client library alone).
  No separate red run was made: for a class that did not exist, red is a failure to compile. The token
  is checked on the calling thread and only the answer is posted: the check is local and short, and the kit calls from
  its own executor. Merges to develop only after Dannan 0.16.0's tag.
  **Built and tested (2026-12-24):** Dannan's develop at eb23c57 and Lugh's client library at 458ac06 in the private
  prefix, built on one node, its tests run once as a consumer of the prefix: 13 for the admin verifier and 11 for the
  token check, all passing, both linked to the prefix's own `libdannan.so.0.16` (`ldd`). No sanitizer run and nothing on
  the node build yet. The coordinator is told and tells the services. The prefix is on all four nodes, from one
  archive checked by SHA-256. Before the
  branch lands it moves to Dannan's 0.16.0 tag. `docs/admin-verifier.md` says what the `<service>:admin` rule does (2c3dfcc).
  **Again on Dannan's 92b859af (2026-12-25), where every schedule returns a cancel:** 2c3dfcc, unchanged, built with no warnings
  and the same tests run once, 13 and 11, all passing (`client160-prefix`, on one node). Named to Louhi and the coordinator.
  The branch is mirrored to the forge since then, by name. The crypto update's branch and the P8 branches over it are not yet;
  they go at once with the release that carries them (the maintainer, 2026-12-25, through the coordinator).
  The pinned packages' prefix for the 0.8 line's gates is unpacked and checked on all four nodes (seven packages, the
  three CMake configurations found, nothing missing from the system); no gate has run on it yet.
  One node has the 0.8 line's Dannan installed in its system, so a private result is read with `ldd`
  for which Dannan it took before its prefix is told to anyone (decided 2026-12-24); the post-quantum one names
  both `dannan_DIR` and `dagda_DIR` for the same reason.
- Dannan's admin scope rule (2026-12-24, on its develop at 57a7fb25): a principal holding `<service>:admin`
  passes every route of that service's API whatever scope the route names; another service's admin scope counts for
  nothing. The port, `Verdict` and `Principal` do not change. It crosses nothing in the adapter, which hands the kit
  the token's scopes whole (`<service>:<name>`) and only this service's. For Lugh's own API on the kit it means
  `lugh:admin` is every scope of Lugh's at once and never a passkey sign-in (Dannan, reading its dispatch: the scope
  check is all the admin scope satisfies, and a route's step-up is then asked of any principal); who may grant it is
  settled when that work starts (owed with Dannan 0.16.0). Dannan's develop has moved four landings
  past eb23c57 with the port untouched, so the prefix stays at eb23c57 until the tag's packages replace it.
- CORS as built (2026-12-24): a route is declared open to other origins where it is declared (`add_open_cross_origin`), and
  `oauth::SpaOrigins` answers which origins from the applications. Not open: pushed authorisation requests, introspection and
  the device endpoints; PAR can be added when a page needs it. The applications are read on each such request, not cached,
  so disabling one closes its origin at once; a cache is a measured step, later.

**Order of work (the maintainer through the coordinator, 2026-12-24: "Your Tir Admin plugin should be higher priority"):** P0
stays first; then the verifier for the admin kit, Lugh's own plugin and CORS, ahead of everything else here; P8.3 to P8.6
follow P0 directly, since the live directory waits on them.
- **The verifier other services wait on** (Aonbharr, Hearth, Manannan and Mimir, each for its own admin plugin): an adapter
  of Dannan 0.16.0's `dannan::admin::Verifier` port over `lugh::client::Verifier` and `HttpsKeySource`, in a package they
  link, with the registration of each service's scopes and audience, and one page to follow (`docs/admin-verifier.md`:
  the CMake lines, the root's wiring, the settings, what each refusal means, registering the service's audience and scopes
  and giving them to the console's application). Answered to the coordinator and Tir Admin, and accepted by the
  coordinator (2026-12-24): one class in `lugh::client`, shipped in `lugh-dev` in the release on Dannan 0.16.0 (the minor
  after 0.9.0, which is on 0.15.0 and cannot carry a 0.16.0 port). The port takes the token's text alone and answers a
  `Verdict`: resolved with the subject, the scopes that begin `<service>:`, `acr`, `auth_time` and the token's `exp` as its
  expiry (Lugh's access tokens carry no name, so none); unresolved (401) for any token the offline check refuses and for
  one bound to a key or a certificate (`cnf`), since the port sees no request to check the binding against; failed (503,
  never 401) while no keys have been read for the token's issuer. Written and built ahead under the 2026-12-23 rule:
  the client library builds without the node (`-DLUGH_BUILD_NODE=OFF`: no Dagda, no Lir), so a feature branch over the
  0.15.0 client changes is built against Dannan's `develop` alone (the commit Dannan names; the coordinator has asked it
  to hold the port steady), tests first, and installed to a private prefix at one path on all four build nodes; then the
  coordinator, Tir Admin, Aonbharr, Hearth, Manannan, Mimir, AthenaSIP and Anghammarad are told. Nothing packaged. Tir
  Admin (2026-12-24): the console sends plain bearer tokens and asks for no bound ones, so the mapping suits it. Dannan
  holds the port at its `develop` commit for 0.16.0, and its step-up reads `acr` and `auth_time` from the principal, so
  the adapter fills both. Branch `feature/admin-verifier`, over the 0.15.0 client changes.
- **Lugh's own plugin:** on `develop` with `tir-admin-ui` 0.1.7
  (`TimerContext` at both roots, `max_age` through `onUnauthorised` and `reauthenticate`, the confirmation as a native dialog, and the step-up offered even when the first read is what is refused), gated once
  on a build node (2026-12-24, daa731b: the new tests red on the old code, 8 of 47, then 60 of 60), and the commit sent to Tir Admin. CORS, the manifest's route, and `whoami`, `cluster`, `node` and
  `/api/v1/dannan/*` come from Dannan 0.16.0's kit and are not written in Lugh meanwhile. Tir Admin (2026-12-24): the
  shared Overview and Dannan sections come with Lugh's branch on Dannan's `develop`, not before (a screen that always
  answers 404 says something untrue); Lugh adds the scopes `lugh:read` (what `whoami`, `cluster`, `node` and the Dannan
  routes need) and `lugh:admin` (which includes every other scope of the service, applied by the service) and keeps its
  own names beside them. The console's registration: kind `spa`, redirect `<console>/signed-on`, post-logout `/`.
  **Mounted in the console by Tir Admin (2026-12-24, daa731b):** its ten steps pass in Chromium, Firefox and WebKit, over
  Lugh's own `fakeLugh` and a stand-in sign-on, with no fault found in the plugin (the one failure, a recent sign-on
  asked for straight after another, was the console's and is mended there). Not covered, and owed when Lugh's server
  carries the kit: its manifest, the module and CORS on a real node, and whether WebKit's "Refused to apply a
  stylesheet" is only the browser driver's screenshots, as it was with another service's plugin, or Lugh's own policy.
- **CORS** (the maintainer, 2026-12-24): on `develop` (`COMPLETED.md`). Which release carries it is the maintainer's yes.

**0.8.1 is released (2026-12-23):** on apt for arm64, `main` (6c80b86) and the tag on GitHub and the forge. Its record is in
`COMPLETED.md`. What is left of it, in order:
1. Done 2026-12-23: the package is on the four live nodes, installed one at a time after a simulated install, Lugh disabled, no
   other package changed and no service restarted.
   Not started, and not to be until the cluster (the maintainer, 2026-12-24, the top of this file). What was learned for
   that start, kept: the proxy on those nodes routes port 443 by SNI in a TCP front-end and ends TLS only in its HTTP
   front-ends; certificates are ECDSA, and a certbot `fullchain.pem` is not served as it stands (it can carry a
   cross-signature by an RSA root), so a renewal deploy hook builds the proxy's file and refuses any RSA; the proxy's
   change is made one node at a time, with a dated copy, a checked candidate, an armed revert and a reload, read first
   by the session that knows that file, and tested from outside on every name and mail port; the keyring is made by the
   maintainer in their own terminal (`init` puts the key alone on standard output and root's password on standard
   error, as `NodeProcessInit.WithACredential` and the install test prove); a patch is one named package on the
   maintainer's yes. The written plan (private, with the hosts' names) is kept for it. Each service is registered as an
   application of kind `api` whose `scope_prefix` is its name, which is also its audience.
2. The amd64 packages are built from the tag and staged; the maintainer signs them. Once apt serves them:
   `gh workflow run install-test.yml --ref main -f version=0.8.1`.

After it, from the coordinator (2026-12-23):
- The maintainer's order (low priority, after the release in hand): third-party dependencies to their latest releases (npm
  lockfiles and overrides, GitHub Actions versions, CI container images), audit before and after with the CVEs fixed recorded;
  Dannan, Dagda and Lir stay pinned; a feature branch, the suite on a claimed Pi, CI green, squash onto develop; no tag without
  the maintainer's yes; report to the coordinator. The release's own lockfile audits clean (0 vulnerabilities, 2026-12-23).
  Done on 2026-12-24 (4de597f, `COMPLETED.md`), reported to the coordinator. Held back: react-router 8 (Node 22.22 and a
  `tir-admin-ui` on 8) and Vitest 5 (Node 22; Debian trixie has 20).
- The crypto update has begun (2026-12-23): Dannan 0.15.0 is tagged, Dagda 0.9.0 is not, so it is on `feature/crypto-update`
  against Dagda's `develop` in a private prefix, by the standing rule below, and stays off `develop` until Dagda's tag. Step 1 is
  the repin alone (the root builds the Suite, the clocks, the files and the environment; custody version 2; the TLS lists and
  their Relaxations), then Lugh's own crypto onto the Suite's ports, then ML-DSA-65 tokens, then the release's documents.
  It also waits on Lir: `liblir` 0.2.1 is built on Dannan 0.14, so the prefix needs Lir built on 0.15.0 (its branch for that
  exists) and the merge to `develop` needs Lir's release on it as well as Dagda's tag.
  Step 1 is done on the branch (`COMPLETED.md`, 2026-12-24): built, tested, and an 0.8.1 state directory upgraded. The
  upgrade's text is `docs/packaging.md`, "Upgrading from 0.8 to 0.9.0"; `lugh` depends on `dannan-tools` (decided
  2026-12-24: a node whose custody is not upgraded refuses to start and names `dannan-custody`, so the tool is there
  without a second install in the middle of an outage). Still unrun, for the release's install test: that text exactly
  as printed, with `apt`, `systemd-run`, the credential store and the passphrase form.
  The store's key (Dagda's answer, 2026-12-24): on 0.9.0 an operator does nothing. `dagda-migrate --to-v20`, which the
  start's warning names, does not exist yet; Dagda takes the command out of the warning. On Dagda 0.10.0 the store is
  sealed again under `StorageKey(v2.derive("dagda/storage/2", 32))`, and Lugh's root must hand over that key in the same
  release: with the wrong key the store is refused at open, never misread. That release's upgrade notes say so.
  The build is in a private prefix
  (Dagda `develop` at cbe0fbf78, reporting 0.8.6; Lir's branch on Dannan 0.15.0). Lir's release on Dannan 0.15.0 will be 0.3.0 (packages `liblir-mqtt0.3`,
  `liblir-client0.3`), not yet tagged: Lugh's Lir pins move when Lir's branch carries that number.
- The sign-on contract Epona asked for, for itself and Hearth, is on `develop` (`docs/sign-on-plugin.md`), with the logout token's check.
- The stack's web and API standard (the maintainer, 2026-12-23; `../CLAUDE-STYLE-2026-web-and-api.md`, section 7), low priority,
  each in the change that touches it and no release for it alone: route objects with `createBrowserRouter` in place of framework
  mode, a browser IoC test, Dannan's `StaticSite`, and the COOP, CORP and Permissions-Policy headers. The dashboard keeps its
  session cookie and CSRF token: Lugh is the identity provider.
- The new build node joins Lugh's cluster as a node (the maintainer's word): plan it, a board note first, tell the coordinator when done.
- Units order themselves `After=time-sync.target` without `Wants=` (systemd.special(7)): Lugh's already does (checked 2026-12-23).
- Versions: Dagda 0.9.0 is on Dannan 0.16.0 (the maintainer, 2026-12-25, confirmed by the coordinator: the background shares need
  what 0.16.0 carries; it was 0.15.0) and Dagda 0.10.0 after it, both one-way; the per-client bound is Dannan 0.17.0's. Where this
  file or a design still puts 0.9.0 on 0.15.0, this replaces it. What it changes for Lugh:
  - P0 is released on Dannan 0.16.0, never on 0.15.0, so it now waits on that tag as well, and the branch has a second move to make.
    Dannan keeps the version 1 derivations through 0.16.x for reading existing state, so the store's key stays as step 1 has it.
  - From Dannan's 92b859af every schedule returns a `contract::Cancel`. Ready since a18c304 (`feature/p8-root`, merged into the two
    after it at 3f01c5c and 3b3c518), built and tested on 0.15.0 (`COMPLETED.md`): the root's own timer is gone, the follower and the lease turn wait on the node's
    (`Time::after`), and the tests' schedules return a cancel. It is written to compile on 0.15.0 and on 0.16.0. The client library
    and P0's branch have none.
  - The admin verifier (`feature/admin-verifier`) no longer needs a Dannan newer than the release's own.
  - P8.6's part B (founding, `Admission`, the sets of five) stays on Dagda 0.10.0 (the coordinator, 2026-12-25): 0.9.0 takes no new
    items, and the founders' mends it rests on are only now landing in Dannan 0.16.0.
  - The node is not built on Dannan's `develop` until Dagda names a commit for it; the coordinator tells us.
- Interim collector rule until Dagda 0.10.0: a Dagda object named from a Dannan agreement register is also named from a Dagda
  register or head space, or stays claimed until the agreement change that stops naming it has committed.
- Anghammarad asks: `ApiClient::verify_app_password` behind its port for mail sign-in, app passwords scoped `anghammarad:mail`;
  principal-change events in place of polling; settle whether its plugin needs `lugh::client` on Dannan 0.16.0. Ruling: Lugh is
  a run-time plugin behind a C ABI, in its own package.
- Anghammarad's scopes for its admin API (2026-12-24, agreed with it; the coordinator's yes is its own): `read`,
  `accounts.write`, `domains.write`, `aliases.write`, `queue.write` and `admin`, with `mail` for app passwords, which `admin`
  does not include. Advised: step-up at `urn:lugh:acr:phr` alone, since Lugh aims for the highest level named; step-up too for
  what moves where mail goes, since that takes accounts over. The maintainer's ruling (2026-12-24, "On when Lugh set"): the
  setting that keeps its sensitive changes for Lugh sign-ins is on by default where Lugh is configured, and off without it.
- Groups in access tokens (asked 2026-12-24 for the DNS service's administration): there are none, nor roles, by design; both
  are in the ID token and userinfo only, `groups` as names and unbounded. Advised: grant the group a scope and check that.
  Putting groups in access tokens would be the maintainer's decision; not planned, and the ask is withdrawn.
- Smaller hardening items owed are kept in the maintainers' private notes until a release carries them.
- Containers (2026-12-24): the build and test gates need none any more. A package's install test in a clean Debian before a
  release stays in docker on the one build node that has it, under a claim (the maintainer's ruling, 2026-12-24, through
  the coordinator).
- **The build cluster's order** (the maintainer, 2026-12-24, through the coordinator: "Add Lugh after Dannan and Dagda"): Dannan,
  Dagda, Lugh, then the others. A claim can still be asked to yield, and an idle session does not see the request, so
  every detached job is watched for its claim as well as its end, and stopped when the claim has gone.
- Lugh's admin plugin moves to the shared shape with `tir-admin-ui` 0.1.7 (contract 1: `../tir-admin/docs/plugins.md`,
  `admin-api.md`, `components.md`), asked by Tir Admin. It sits after the dependency update and the sign-on contract, as one
  dashboard change with the route objects above, and replaces the move to 0.1.6 in item 2 below. Its manifest route, CORS and
  bearer tokens still wait on Dannan 0.16.0.
- The move to 0.1.7 (2026-12-24, `feature/plugin-ui`) is the library's version, the step-up by age and the timer at both
  roots, and no more. What the contract asks and Lugh does not yet do, read against 0.1.7 and owed with the node's work on
  Dannan 0.16.0: the scopes `lugh:read` and `lugh:admin` (the sections test only `lugh:directory.read` and
  `lugh:audit.read`, so a holder of `lugh:admin` alone would see only their account); the step-up's error code
  `step_up_required` (Lugh answers `phr_required`); lists as `{items, next}` with a cursor, sort, filter and `q`; `If-Match`
  on every change (none is sent for policies, group members, an application's access, factors, sessions and app
  passwords, and a group's change falls back to `*`); the library's Overview as the first screen and its Dannan sections,
  which read `whoami`, `node`, `cluster` and `/api/v1/dannan/*`.
  Decided while writing, with reasons: Lugh's own page passes no age to its sign-in (Lugh's API asks a session for a level
  and never an age, and `/signin` takes none); an age of 0 is passed as it stands, so the offer tests for a value and not
  its truth; the offer is drawn before anyone is read too, since a refusal of the first read otherwise leaves a page with
  no way on; the timer at the roots has no test, as no screen of Lugh's uses it yet.
- Standing rule (the maintainer, 2026-12-23): while waiting on an upstream release, build and test against the upstream's
  `develop` in a private prefix, on a feature branch, behind the critical path and on ordinary claims. It merges to `develop`
  only after the upstream's tag, and nothing is packaged, released or deployed on an untagged pin. An integration fault goes to
  the upstream's session and the coordinator at once. For Lugh: the Dagda 0.9.0 move (on Dannan 0.15.0, with item 4 below)
  against Dagda's `develop`.

Lugh steps run at -j2 or less.

Local `develop` goes to GitHub and the forge once the suite has passed; until then GitHub's `develop` is the branch
`feature/hosted-ci` (`main`, the x86-64 CI job and the install test). What GitHub needs sooner, a CI fix say, goes on that branch
(`git push origin feature/hosted-ci:develop`) and is merged to `main` and to local `develop`. Push by name, never `--all`.

Every gate from now on has one run with `-fsigned-char` on a build node, or a hosted x86-64 job whose failures are read (the
coordinator, 2026-12-11; the reason is under "Standing decisions").

Next, in order:
1. Hosted CI's standing parts (the mend itself is done, `COMPLETED.md`). At each repin its install lines change with the pins, and
   Dannan's library package changes its name at a minor release (`libdannan0.15`).
   Hosted CI in general: a run that fails is fixed the same day, and switching one off needs the maintainer's yes. After each release,
   once its packages are served for both architectures and not before (a failed hosted run sends the maintainer an email):
   `gh workflow run install-test.yml --ref main -f version=x.y.z`.
2. The admin console's plugin: the UI part is on `develop`, with `tir-admin-ui` 0.1.5 and every screen tested in both
   forms (`COMPLETED.md`). Tell the library's
   session when its use here is on GitHub's `develop`, for its `LLMS.yaml`.
   With the next dashboard change, take `tir-admin-ui` 0.1.6 (8f73496, 2026-12-11): its confirmation dialog, which six
   screens use, becomes the browser's own `<dialog>` and keeps the focus. The screens need no change; a test that
   dispatches Escape needs a real key press (`userEvent.keyboard`). The manifest,
   CORS and bearer tokens wait on Dannan 0.16.0. `main` still names the private project until the next release.
3. Loosen Dagda's limit in `debian/control` from `<< 0.8.3~` to `<< 0.9~` with the next repin, and only together with
   `>= 0.8.5`: 0.8.4 is on apt for amd64 by accident, has the collector's fault and must not be used, and `deb.yml` takes the
   newest version the control file admits (today 0.8.2; CI and CodeQL name 0.8.2 themselves). (The coordinator
   asked, 2026-12-10; Louhi takes any 0.8 patch). Nothing found needs it tighter: the runtime dependency comes from
   the library's own package name (`libdagda0.8.2`), and `lugh-dev` does not depend on Dagda.
4. P0, when Dannan 0.15.0 is tagged. Its repin also brings (the coordinator, 2026-12-10): b4f9240 removes
   `steady_time_source()` and `system_wall_clock()` and their defaults, so the composition root builds
   `SteadyTimeSource` and `SystemWallClock` and hands them in, and an options clock left `nullptr` throws; 237b3f2
   makes a cleanly stopped peer read whole, not minority. `LLMS.yaml` follows format 0.7.0 and was rationalised on
   2026-12-10 (GoogleTest, internal algorithms and self-evident components out; `deviations`, `manifest`, RFC 9470 in). Before the
   tag: read it once more against the release, set `checked_against`, add `project.version` (format 0.8.0), and Dannan's and Dagda's `manifest` if they are
   there by then, and run the format's checker.

   Dannan 0.15.0 also refuses to stamp more than 5 s past the wall clock (`now()` throws `ClockOutOfBounds`). Read on
   2026-12-11: nothing of Lugh's takes a hybrid stamp, so the repin needs no change for it. From P8 on, a write to a
   Dagda space ordered by the hybrid clock can meet it: that one operation answers unavailable, with no tight retry and
   no stop, and no lifetime is ever judged by such a stamp.
   Its partition reading counts votes (the Dannan session, 2026-12-11; its docs/guide/membership.md, "Votes" and "Partitions"): a peer
   that stopped on purpose makes no minority, and a stop pushes its notice for up to `NodeConfig::leave_notice` (1 s). Lugh reads no
   partition state today; P8.2 does, and its tests expect this reading.
5. The small fix is on `develop`, tests first (six red, then the suite once, 1095 of 1095, release build, 2026-12-11). It is
   released with 0.8.1, whose `CHANGELOG.md` and `COMPLETED.md` describe it. With it, agreed by the coordinator on 2026-12-11 and done: the library
   refuses an ID token whose `iat` is more than 60 s ahead (test first, red; then the suite once, 1096 of 1096, release
   build, 2026-12-11), and the unit has `After=time-sync.target`, which orders the start and must never hold it (no
   `Wants`, no `Requires`; `systemd-analyze verify` passes). A third piece comes in the release after: its design
   (`build/clock-signing-design.md`, not in the repository) is accepted with conditions, and it waits for Dannan 0.16.0.
   After that, a design to the coordinator first, "withdraw this signing key now": a leaked key as well as a wrong clock,
   who may do it and with what proof, what each relying party sees and when, and never the last key by one node alone.

6. The install on three live nodes, for the admin console, comes with the release on Dannan 0.15.0 and not with 0.8.0 (the
   maintainer, through the coordinator, 2026-12-11). Before anything is touched: an install design, to the coordinator
   first and then to the maintainer. It covers the cluster port (one node takes no connection from outside and dials
   out), HAProxy by host name, memory (one node has 4 GB), an apt simulation that stops if it changes a package another
   service uses, a way back that is tried first, and root's password seen by the maintainer alone. No reboot, no general
   upgrade, no restart of another service. The stores there start on Dagda 0.8.5 or later. The nodes' names stay out
   of this repository. The console is tried first on a throwaway cluster on the build nodes, once the plugin works (the
   release on Dannan 0.16.0), then live. Its example users have limited roles; which roles is still being settled.
   The design and the answers to its review are in `build/live-install-design.md` (not in the repository). What decides the
   shape: nothing in the P8 plan brings an existing sealed store into Dagda (P8.3 starts from a new genesis), so a directory
   installed before P8 starts again when the cluster comes, unless an import is added; and sign-in on any node needs P8.5
   and P8.6, not P8.3 alone. The coordinator accepted the answers (2026-12-11). Next:
   Answered 2026-12-24: wait for the cluster (the top of this file). The install design's points hold for that start.

Paused until the update is done: the `StaticSite` move, B1, B3, P8.2 onward (P8.3 carries the caught-up health check),
dependants items 2 and 3, Aonbharr's L2, and anything else the update does not need.

## Open, owned by Lugh

- **One admin, two frames** (the maintainer's ruling through the coordinator, 2026-12-25: an admin interface does not care what it
  is served under, is a container for its system's plugin, and looks like the others). Checked by reading and
  answered by the coordinator the same day (Standing decisions). The gaps: factors and a password are changed only on the
  standalone page; that page has a root of its own (`main.tsx`) and does not mount the plugin; the user's pages, the admin's
  and the API share one listener; the enrolment link and "your account at Lugh" are built from the address the API was reached at
  and not from the issuer; plain tables and secrets where the library has `DataTable` and `SecretOnce`. The work,
  after P8 with the admin kit's and none of it in P0:
  1. The API answers the enrolment link whole, built on the issuer (test first).
  2. The account (factors, password, sessions, app passwords) becomes a user's page beside sign-in and leaves the dashboard,
     and the QR symbol and the code grid go with it.
  3. The standalone admin becomes `tir-admin-ui`'s shared host (Tir Admin writes it, once for every project) mounting Lugh's
     plugin, on a listener of its own; `init` registers its client.
  4. `DataTable` and `SecretOnce` throughout, with the `{items, next}` lists.
  5. Read the sign-in against the coordinator's Origin rule: a route that sets or reads a cookie takes only `https://` and the
     request's Host as its Origin, under any name, the front door passing Host unchanged; a route that returns a bearer token and
     sets no cookie takes its own origin or one in the configured list. Dannan's kit refuses any other with 403, and Lugh writes no
     check of its own where the kit has it. Lugh's passkey ceremonies take the issuer's origin only, as they must.
  6. Routing (the maintainer, 2026-12-25, the last word on it: "Proper grown up RESTful paths, no amateur-hour hash or query routing,
     real paths, path base injection (that's what the admin shell is for), refreshes work properly, hard linking works properly. No
     exceptions."). An admin is on its own host name, and nothing in it names "/" or a fixed path: the shell is given its base and
     hands it on, and router, links, assets and API addresses are built on that. The plugin's router already is. Lugh's gaps, whose
     plan the coordinator accepted the same day: the standalone page has no base (`/api/v1`, `/signin?continue=dashboard`,
     `/signout`, Vite's `base`, the manifest's `/assets/plugin-<hash>.js`); signing in returns to the first screen and not the one
     asked for; the node serves its files at the root only, and takes a last segment with a dot for a file; its page policy,
     `base-uri 'none'`, rules out a `<base>` element. Before any admin work merges: three browser tests on the built admin under a
     base that is not "/", red first (a hard link to a deep screen, a refresh there, a link that keeps the base), and a fourth
     of ours, a hard link opened signed out.
     The sign-on's return, accepted: redirect URIs stay matched exactly, since a looser match lets a code go to an address nobody
     registered, so the base is part of the registration (origin, base, `signed-on`, and origin and base for the post-logout);
     the screen asked for is kept by the shell in sessionStorage under the request's `state`, checked to be under the base, and
     never put in the redirect URI; no plugin has a screen named `signed-on`; `init` is told the admin's public address, as
     registration data. API paths and router targets joined to the base are allowed. The issuer's `/signin`, `/oauth2` and
     `/.well-known` are published addresses and outside the ruling; the account page uses real paths. The one design is
     accepted, and is read before any admin work: `docs/admin-base.md` in Tir Admin's tree. For Lugh it means: the base is
     a setting of the listener, filled into a meta tag of the page as it is served (no `<base>`, so the page policy stands); any
     GET under the base answers the page except under its reserved names, never decided by a dot; another method there is 405; the
     manifest's `entry` loses its leading slash (the console refuses the old form from its 0.2.0); the plugin finds its own files
     beside its module, and builds paths with the library's helper; the gate runs the library's source check and its
     `checkRouting` tests. Order, after the trial: the library, Dannan's part in 0.17.0, then Lugh's admin.
     At `signed-on` with a `state` unknown, used or missing, the shell exchanges nothing and goes to the base (accepted, with its
     browser test). A refresh after a sign-on by Lugh: "sessionStorage for all" (the maintainer, 2026-12-25): the
     shared host keeps the token in sessionStorage for the tab, as it does the password session, and not in memory with a redirect.
     A duplicated tab copies sessionStorage, and a refresh token used twice ends the sign-on, as does a
     reload that lost a refresh's answer: in those two cases alone the shell signs on afresh by one redirect that ends on the same
     screen (accepted by the coordinator, who tells the maintainer). Lugh gives reuse no grace period: catching it at once is what
     bounds a stolen token. The library builds it. User apps follow the same routing rule (the maintainer, 2026-12-25), so the
     account page does too, by the design's items 1 to 3, 7, 8, 10 and 11.
  7. Dark and light, both the library's (the maintainer, the same day); the two rules of Lugh's own go with the account page.
  The web standard's amendment is the coordinator's to draft and the maintainer's to approve; nobody edits it meanwhile.
- **Law 2 as reworded is not met yet** (the maintainer's "Carry it as written", through the coordinator, 2026-12-25; the text is
  in `docs/principles-and-laws.md`, after Dagda's eed9af232). Found by reading the code against it:
  - No share is reserved for loader or background work, and there is no option for one. Session refresh, key rotation and logout
    delivery run off timers on the same I/O threads as the clients, so nothing holds them back on purpose, and nothing bounds
    what they cost a client or raises them with their backlog.
  - Nothing removes an expired refresh token family. It is refused when presented, but its record stays in `grants` for good.
    Sessions do leave, by the minute's refresh. The place for it is P8.5, when the families move to `lugh/secrets`: Lugh removes
    the names and Dagda collects.
  - A compaction runs inside the write that makes a table due for one, so that client waits for all of it. The sealed store is
    frozen and goes with P8.5, so it is not worth mending there unless the live directory waits long.
  The shares come from Dannan 0.16.0, its item (g5), for every project: `Context::shares()`, a `Demand` for each kind of work
  (`lugh/refresh` and so on), a floor for each class, all of an idle node, a rise with demand to a bound, and the options. Lugh
  writes no scheduler: when it moves to 0.16.0 it declares a demand for session refresh, key rotation, logout delivery and the
  removal of what has expired. The other two are P8.5's (both agreed with the coordinator, 2026-12-25).
- **A step-up that starts again forgets the level it wanted** (found by reading, 2026-12-11; not reproduced). In
  `lugh/signin/pages.cpp`, the form drawn again when a sign-in has ended, and the one after a refused passkey, carry no
  `acr`. The level is still enforced where it matters, since the authorisation request checks it and sends the person
  round again, so the cost is one more trip. Small: carry the wanted level through both, with a test first. After the update.
- **The address limit and pages** (Tir Admin's check in the console trial, 2026-12-25: 429 after 25 token requests in 40 s, shown as
  "Lugh did not answer"). Two faults, both confirmed in the source; after the trial, tests first:
  - A 429 names no origin, since `lugh/http/router.cpp` takes the limit before it looks the origin up, so a page can never read it or
    the `Retry-After` that is exposed to it. To change, for a registered application's origin only, with `docs/oauth.md`, "From a page".
  - `RateLimits::open` (a burst of 30, then 30 a minute, by address) is one bucket for every open route, preflights too, and a request with a good code or
    refresh token spends it as junk does. A few people behind one address reach it. To design: a limit of its own for them.
- **Several `acr_values` are read as the highest, where a service means any of them** (found by reading, 2026-12-24, on
  Anghammarad's step-up design). Dannan's admin kit accepts any level on a route's list and names them all in its challenge;
  `lugh/oauth/request.cpp` keeps the highest Lugh knows, as `docs/oauth.md` says. So a client that copies a challenge of `phr`
  and `mfa` sends a person with only a TOTP to a passkey they may not have. Never weaker than asked, so no hole. To decide: the
  lowest level named, against OIDC Core's order of preference. Until then the client sends the lowest accepted level alone.
- **The admin console's first plugin is Lugh's admin UI** (the maintainer's order through the coordinator, 2026-12-10: Lugh is
  the first service, all the way through, because sign-on needs it). Its contract is `../tir-admin/docs/plugins.md`, the
  example `../tir-admin/spike/service/`. The order of work:
  1. The dashboard onto `tir-admin-ui` (`github:tomdionysus/tir-admin-ui#0.1.5`; its
     `docs/moving-from-lugh-admin-ui.md`), with one table of route objects for the standalone page and the plugin.
     Only what is Lugh's own stays in `dashboard/`; what another service would use is offered to the library's session.
     `components/QrCode.tsx` stays Lugh's until a second project needs it (that session, 2026-12-11).
  2. The second Vite build, one self-contained module, and the manifest.
  3. Bearer tokens on the API beside the cookie, scopes checked on each call; CORS; the console registered as one `spa`
     application. The CORS and bearer ports belong in Dannan's HTTP core, 0.16.0, so these wait for it.
  4. Step-up for tokens by RFC 9470's challenge, agreed and described below; written with the bearer part of step 3.
  5. The same screen tests in both forms, standalone and mounted as the plugin: done (`app/screens.test.tsx`). A new screen
     gets its line in that file's table.

  The coordinator's six points for every plugin (2026-12-11) are these steps. Done: the route table, both entries, the API client
  handed in at the root, the tests in both forms. The dashboard uses no event stream; if it comes to, its source is handed in at the root as well.

  Where it stands (2026-12-10): steps 1 and 2 are merged to `develop`. Decisions:
  - `package-lock.json` names the library as `git+ssh://git@github.com/...#<commit>`, which is how npm writes a GitHub
    dependency. It stays: `npm ci` installs it with no ssh key (seen twice in that container).
  - Moving `tir-admin-ui` to a new tag: change `dashboard/package.json`, then name it to npm as well: `npm install
    --package-lock-only --save-exact -w dashboard tir-admin-ui@github:tomdionysus/tir-admin-ui#<tag>`. A plain `npm install`
    keeps the old tag's commit and says nothing (seen 2026-12-10 and 11); `build/console/check.sh` does this and compares the two.
  - One table of routes (`app/screens.tsx`) for the page, the plugin and the tests. Each root gives the screens their API
    client and a `Place`: `embedded`, Lugh's `origin` and `signIn(acr)`. The enrolment link is made from that origin, since
    `window.location` would be the console's. The output path is unchanged.
  - A refusal for want of assurance (403 `phr_required`, or a 401 that names a level) shows the step-up notice in both,
    rather than leaving at once, which would lose what was typed. The level goes to the console as Lugh named it.
  - With a token `/api/v1/me` has no `session`. The Account screen keeps sessions and app passwords, which take any caller,
    and sends the person to Lugh's own page for factors and password.
  - The plugin's manifest is written as `tir-admin.json`. The node leaves dot-files out and reserves `/.well-known`, so
    serving it there is C++ still to write, with CORS.
  - `lugh/ui` (`@lugh/admin-ui`) stays until Ilmarinen's admin, its one other user, has moved to `tir-admin-ui`; then it goes,
    with its tests (say so in `COMPLETED.md`).

  Decided by the maintainer (2026-12-10):
  - Every person's token needs `phr` to administer, as a session does; a service client acting for itself is unaffected.
    Written in `router.cpp` (`write_phr_required`, which handlers use too). A session keeps `403 phr_required`; a token
    gets RFC 9470's `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` and
    `acr_values="urn:lugh:acr:phr"`, and `phr_required` in the body. Agreed with Tir Admin: the library's `ApiClient`
    (0.1.2) reads the challenge, so the plugin parses nothing; the console sends the string unchanged as
    `acr_values` to `/oauth2/authorize`, and shows an error rather than loop. `WWW-Authenticate` must be in
    `Access-Control-Expose-Headers`.
  - Factors and password stay on Lugh's own page, and the console links to it: no token may ever change how a person signs in.

  Tir Admin's two questions, answered from the code (2026-12-10):
  - A refresh with a narrower `scope` keeps the level: the family stores the `acr`, `amr` and `auth_time` of the sign-in it
    came from and every refresh issues with them (`refresh_tokens.cpp`, `flow_routes.cpp`); the test is in
    `PhrIsMetByAPasswordAndASecurityKey`.
    An older family never rises: after a step-up the console must use the new code's refresh token.
  - `acr_values=urn:lugh:acr:phr` with a session below it goes to sign in, never back with a code; with `prompt=none` it
    is `login_required`. Tested (`PhrIsNotMetByAnMfaSession`, `PhrIsMetByAPasswordAndASecurityKey`).
  - Narrowing the scope does not narrow `aud`: each token names all the application's audiences. Refresh tokens are single
    use, so two refreshes at once with one token end the family: the console must refresh one at a time.

  So each service must refuse a token without its own scope (Tir Admin, 2026-12-10, going into its `docs/plugins.md`). Every
  scoped route does (`router.cpp`, 403). In 0.8.0 the `add_authenticated` routes under `/api/v1/me` ask for none (read in the
  code, not run; `develop` asks), so there a person's token with Lugh's audience and no `lugh:` scope can:
  - read `/me`, and list and end that person's sessions;
  - list and revoke their app passwords. Making one needs the scopes it is given, `lugh:directory.read` at least.
  Factors and password are safe: both need the person's own session.
  - Decided by the maintainer (2026-12-10): a person's token needs at least one `lugh:` scope to read there, and must come
    from a `phr` sign-in as well to end a session or to make or revoke an app password. A browser session is unchanged.
    The handlers ask it, not the router by method: the factor and password routes must go on answering a token
    `403 forbidden`, or a console would step up and be refused again.
  - It is released with the crypto update (Dannan 0.15.0), the maintainer's choice over a 0.8.1 patch: 0.8.0 keeps the gap
    until then. Tir Admin does not register the console with Lugh's audience before that release; tell it when it is out.

  What Lugh lacks, read against the code on 2026-12-10:
  - Lugh sends no CORS header anywhere. The console needs its origin allowed on `/oauth2/token`, on the API (with the
    preflight answered without a token, the headers
    `Authorization, Content-Type, If-Match` allowed, `ETag, WWW-Authenticate` exposed, `Vary: Origin`, and the same on errors), and on the manifest and the module; never credentials. Which origins is
    a setting, and an empty one keeps today's behaviour.
  - A route for `/.well-known/tir-admin.json`.
- **Link dependencies, never copy their sources** (the maintainer, 2026-12-07):
  - Done (6fc86fe, merged to `develop` in 0782c70): Dannan and Dagda by `find_package` from the debs or an install
    prefix; `LUGH_SYSTEM_DEPENDENCIES` gone; packaging, CI and docs follow.
  - Done (d6a8bf5): Lir by `find_package(lir 0.2.1)` from `liblir-dev`; normal builds fetch nothing.
  - Sanitizer and fuzz builds clone Dannan and Dagda from source at the same pins until their sanitized debs exist
    (the coordinator's ruling; Dannan's in 0.16.0, Dagda's with its first release on Dannan 0.16.0).
  - Done (3b48084): `lugh-dev` (`find_package(lugh)`, `lugh::client`, no Lir) and `lugh-topics-dev` (the `topics`
    component, `lugh::client_topics`, on `liblir-dev`); a staged install built a consumer with and without `topics`,
    and `topics` is refused where its targets are absent. Ships in 0.8.0 for Kvasir, Louhi and Lir 0.3.0's
    `lir-plugin-lugh` (which links `lugh-dev` only).
  - Done (2026-12-08): Dagda 0.8.2 for 0.8.0, whose collector always runs, which Lugh's no-collector rule rests on;
    nothing Lugh calls changed.
- **Move onto Dannan's `http::StaticSite`** (in 0.14.1, since 0.13.0): Lugh's own `StaticSite` duplicates it, and the
  move clears IoC breach B3. Paused until the update is done.
- **P0, post-quantum crypto behind ports** (the maintainer, 2026-12-06, outranks everything): Lugh's crypto moves onto
  Dannan 0.15.0's `dannan::crypto` Suite, built in the root, with ML-DSA-65 beside ES256 and EdDSA for tokens; today's
  free functions (`dannan::identity` sign, verify, HMAC, AEAD, HKDF, Argon2, `random_bytes`) are injected instead.
  Lugh's needs resent to Dannan in full (2026-12-07); Dannan confirmed every one in 0.15.0. Already on
  `feature/crypto-ports`: the signers and verifiers, `EvpHash`, `EvpHmac` sha256 and sha1, `EvpAead` and `EvpHkdf`,
  `Argon2id` as `PasswordHash` (verify holds a PHC string's costs to given limits), `SystemEntropy` as `Entropy` (the
  free `random_bytes` stays, and Lugh's IoC check may forbid it), custody upgrade (`kdf_v1` kept through 0.16.x, for reading), and
  ML-DSA-65 identity with handshake v3. Still to come: step 3, per-listener TLS groups, with the negotiated group
  exposed per connection. Sanitized debs (arm64) in 0.16.0. Dannan's OpenSSL floor becomes 3.5 (`find_package`,
  `find_dependency`, Depends; breaking): Lugh's own OpenSSL requirement and Depends follow at the P0 repin. Waits on the 0.15.0 tag; Lugh does not pin `feature/crypto-ports` (no Lugh-side copies of Dannan's ports). Dannan's
  answer to Lugh's needs (2026-12-07):
  - The root builds `crypto::openssl::EvpSigner` and `EvpVerifier` for es256, ed25519 and ml_dsa_65; ES256 signatures
    are raw r||s. `EvpHash(sha256)` serves PKCE and DPoP.
  - Custody v1 to v2 by `dannan-custody upgrade`; `kdf_v1` stays through 0.15.x.
  - The JOSE "alg" map is Lugh's own (ML-DSA-65 per RFC 9964).
  - TOTP: `EvpHmac(sha1)`, wrapped by Lugh in `Relaxation::admit`.
  - TLS for browsers and LDAP clients: step (3) landed on `feature/crypto-ports` (ba71d8a, 2026-12-07, untagged).
    `listen::TlsTuning::groups` and `signature_algorithms` are required, set from `suite.tls` (X25519MLKEM768,
    mldsa65). A classical certificate or group (the browser-facing ECDSA certificate) needs `tuning.classical.logger`
    and a `crypto::Relaxation` in `.certificate` or `.groups`, which WARNs per connection. The
    `tls.relaxations.<name>.refuse` setting comes from `supervise::add_relaxation_setting` and `relaxation_setting`. A
    listener with a bad tuning throws at `start()`; `Stream::group()` names the negotiated group. The root wiring is
    the `run_node_program` example in `node_program.h`.
  - LDAP and TLS 1.2 (the maintainer, 2026-12-08): off by default. It is allowed only under a named Relaxation with
    its refuse setting, a WARN on each connection. TLS 1.2 cannot carry the hybrid group.
  IoC breaches B1 and B2 are fixed with it.
  Step 2, as read on 2026-12-24 (vectors written; no call site moved; no decision of the maintainer's needed):
  - One plain struct of references, `lugh::crypto::Ports` (Dannan's `Suite` shape), built in the root and handed to
    constructors: `Entropy`, `Mac` HMAC-SHA256, `Mac` HMAC-SHA1 (TOTP alone, admitted by its Relaxation), `Aead`, `Kdf`,
    `PasswordHash`, and the token signers and verifiers by JOSE algorithm. A class takes only the port it uses.
  - Random bytes: apps, app passwords, challenges, factors, the directory's ids, the keyring manager, the issuer, refresh
    tokens, sessions, the store's log format, signing keys, and in the client library `dpop` and `oauth_client`.
    HMAC-SHA256: challenges, pre-sessions, sessions. HMAC-SHA1: `totp`. Argon2: `crypto/argon2.h`, `password_hash`, the
    keyring. HKDF: the keyring and `store_domain`. AEAD: `crypto/aead`. Signatures: `signing_keys`, `client/jose`,
    `oauth/dpop`, `webauthn/ceremony`.
  - SHA-256 and the constant-time comparison stay free functions: pure, and fixed by PKCE, RFC 7638 and WebAuthn, so a port
    would have one implementation for ever.
  - What is already stored must still open: a test for each of a password record, a sealed record and a keyring, with
    fixed vectors, before any call site moves. All three are written and pass (2026-12-24, on the branch: the password's from `openssl kdf`, the log's and keyring's from Node's crypto). Lugh's
    records hold the costs, salt and hash apart and no PHC string, so they are checked by the port's `derive` under Lugh's own
    ceiling and a constant-time comparison: nothing stored is rewritten. The client library's constructors change once more, so its users are
    told of both changes together.
  - In slices, each one building by itself: (1) data at rest, the AEAD, KDF and entropy for the keyring, its manager and the
    store's log format, with the root and the test rig; (2) passwords and the MACs (sign-in, sessions, TOTP); (3) random ids and
    tokens everywhere else; (4) signatures, with the client library; (5) the IoC check forbids the free functions. Data at rest
    first, because the vectors guard it and a mistake there is the one that cannot be undone.
  - Decided while writing slice (1) (2026-12-24, on the branch):
    `lugh::crypto::AtRest` is entropy, AES-256-GCM and HKDF-SHA256, built in the root and not taken from the Suite, because what
    is on disk fixes them and the Suite moves with the wire. `Keyring` is a value that is copied, so it holds no port and each
    call is given one; `KeyringManager` and `SealedStore` hold it. A coroutine takes it by value: a reference would dangle.
  - Slice (2) (2026-12-24): a stored password keeps the bytes it has (costs, salt, hash), so it is made and checked through the
    port's `derive` and a constant-time compare, never through its PHC `hash` and `verify`, whose stored form is another. The
    ceiling on a record's costs stays Lugh's (`Argon2Costs::valid()`), held before any work. A password's salt is the entropy port's.
    `Challenges`, `PreSessions` and `Sessions` take a `Mac` (HMAC-SHA256, named by the root); TOTP alone takes HMAC-SHA1, under its Relaxation.
    TOTP's Relaxation is `totp.sha1`, set as the others are by `tls.relaxations.totp.sha1.refuse`: one list and one helper
    of Dannan's for all of them, though it is no TLS setting. `Factors` holds it and asks once for each code that is right,
    not once for each HMAC: a check computes three, and a wrong code let nothing in (Dannan's `RelaxedVerifier` counts the
    same way). Refused, a right code is answered as a wrong one, at sign-in and at enrolment, so passkeys and recovery codes remain.
    `KeyringManager` is handed Argon2id by itself and not in `AtRest`, because the store never stretches a passphrase;
    `ClientAuthenticator`, which only checks secrets, takes Argon2id alone. A session's form token is made by the `Sessions`
    object and no longer by a static function, since the MAC is the object's.
  - Slice (4), as designed (2026-12-24, on the branch): the JOSE algorithm is Lugh's own enum in the client library, with the values the
    stored signing keys already hold (0 ES256, 1 EdDSA), because Dannan's has no ML-DSA and step 3 adds it there. The client
    library's `SigningKey` becomes its own value over Dannan's `Signer` port: made by `generate(signer)` or
    `from_pkcs8(signer, der)`, and it signs, gives its public key and its PKCS#8 as now, so only the places that make a key
    change. Checking takes `Verifiers`, one reference to Dannan's `Verifier` for each algorithm, handed by the root to whatever
    checks a JWS, a DPoP proof or a passkey. WebAuthn stays on ES256 and EdDSA, what authenticators have. Reading which
    algorithm a SubjectPublicKeyInfo is for stays a free function: a parser, not a choice. The store's key keeps
    HKDF-SHA256 through the version 1 cluster key the root loads, as step 1 left it. `Signers` and `Verifiers` are kept by value, a pair of
    references each; a free function takes them first and a constructor after its other cryptography or its clock.
  - Slice (5) (2026-12-24, on the branch): the IoC check refuses Dannan's free functions (random bytes, MACs, HKDF, AES-GCM,
    X25519, Argon2id, signatures) and OpenSSL's own calls outside the root and the adapters. A plain SHA-256, a comparison in constant
    time and the public key parser stay free: they keep no secret and take no choice. Lugh's own `random_bytes`, which is handed the
    entropy port, stays; only a call without the port is refused. The install test's program is its own root.
  Step 3, ML-DSA-65 tokens, as designed on 2026-12-24 (RFC 9964, May 2026; both slices are on the branch). Two slices:
  - Slice 6, keys and checks: `SigningAlgorithm::ml_dsa_65 = 2`; JOSE `ML-DSA-65`; the JWK is `kty` AKP with `alg` (required) and
    `pub` (1952 bytes), a `priv` refused; its thumbprint is over `alg`, `kty`, `pub`; the signature is 3309 bytes, so each
    algorithm's length is checked by its name. The verifiers, client assertions and DPoP proofs take it; `jwks` of an
    app may hold AKP keys. The store's cap on a private key (4096 bytes) rises, since OpenSSL's PKCS#8 may hold the seed and the
    4032-byte key. The HTTP server's request head cap goes from Beast's 8 KiB to 32 KiB, a form's from 8 to 34 and a JWS's to 16: a token and its
    proof both signed so are over 12 KiB. WebAuthn stays on ES256 and EdDSA.
    An upgraded directory makes its ML-DSA-65 key at its first start, able to sign at once and not after the hour a rotation
    waits: no token is signed with it until an administrator registers an app or changes one, and by then it is published.
    A stored key of algorithm 2 does not decode on an older Lugh, so the upgrade is one-way: the changelog says so.
  - Slice 7, what signs: ML-DSA-65 by default. An app record says when its verifier takes only ES256. ID and logout tokens
    follow the app; an access token follows its audiences, classical if any of them is. Metadata, the console's Keys and
    app pages, and `rotate` follow.
    How an access token's algorithm is found (2026-12-24): each registered api among its audiences says by its own record, and
    for the audience `lugh`, or an app with none, the app's record says; ES256 if any of them says so. So an upgraded
    directory changes no token until an administrator changes a record. The token route finds it once, after the client is
    authenticated and before a code or refresh token is spent; ID and logout tokens take the app's own.
    In the record it is flag bit 4, set for ML-DSA-65, so a record written before is ES256.
    Decided while writing it (2026-12-24): an api among the audiences that is no longer registered counts as ES256, since nothing
    says what it reads. Before a code or a refresh token is spent the route also asks whether the directory signs with that
    algorithm at all, so refusing ES256 costs nobody a refresh token. The ID token's `at_hash` stays SHA-256, because no
    document names a hash for ML-DSA-65 there. The app field in the API is `token_signing_alg`, `ML-DSA-65` or `ES256`.
  - **Lugh signs with ML-DSA-65 by default; ES256 is for an external verifier only** (2026-12-24, from the maintainer's recorded
    rulings on post-quantum crypto: classical for external systems only, each a named Relaxation, logged, with a refuse
    setting). ES256 signing is the Relaxation `tokens.es256`. An app registered before the change keeps ES256 until an administrator
    changes it, because its verifier may not know ML-DSA-65; a new one gets ML-DSA-65 unless told otherwise.
- **Aonbharr's L2**: the DPoP proof check moved into `lugh_client` for relying parties (blocks nothing), after P0.
- **IoC fixes after the mission**: the check's gap (file reads; slice 5 closes
  the free `random_bytes`). B3 goes with the move onto Dannan's `StaticSite` (above).
- **After P8.1, for dependants** (the coordinator's placement, 2026-12-07):
  - Dependants item 2, principal events over Lir with a monotonic version, and the status read `lugh:principals.status`
    (`2026-11-15-principal-events.md`; Kvasir, Mimir, Louhi).
  - Dependants item 3, app-password verification over the network (Kvasir, `2026-11-20-dependants.md`):
    `ApiClient::verify_app_password(principal, app_password, deadline, executor, done(Outcome{ok, principal_id,
    disabled, retry_after}))`, a service-principal route under a scope such as `lugh:credentials.verify`; constant work
    for an absent principal; an outage answers unavailable, never a refusal; any Kvasir node to any Lugh node. Blocks
    only Kvasir's Lugh plugin.
- Not scheduled:
  - Hashing on `sched::WorkerPool`; until then the hashing queue is unbounded, a known gap.
  - Socket activation for the listeners: `inherited_socket` checks LISTEN_PID, which a test cannot set.
  - `@lugh/admin-ui`'s later asks, each from one consumer alone: Lir's payload viewer, Mimir's number tile with a
    sparkline and monospace editor, Louhi's read-only JSON view.
  - More coverage, if wanted: the LDAP connection's controls over the wire first (`docs/coverage.md`).

The dependants (Louhi, Kvasir, Mimir, Lir's plugin) are told of each change before it lands and at each tag.
Louhi's suite passes on the staged `lugh-dev` 0.8.0 (2026-12-10, its report: 446 tests, 432 passed, 14 skipped for want of
Docker or XFS; the package's sha256, cddbaac1..., is the staged one). It uses fakes, so signing in against a running node is
not covered. Kvasir and Lir have still to report.

## Waiting on others

Audited against the installed debs and the owners' trees (2026-12-07, the maintainer's order; the table went to the
coordinator).

- **The coordinator**: the questions of 2026-12-26 under "Resume here".
- **Dannan and Dagda on the cluster model**: the calls and behaviour the conforming work needs, and which releases carry them. The versions below were
  given before the redesign and are to be asked again.
- **Dagda** (its answer of 2026-12-24, which replaces the versions it confirmed on 2026-12-07):
  - 0.8.1: the register-space collector (Dagda always collects; Lugh never does). Lugh 0.8.0 links it.
  - The durable acceptor store (P8.6), `DurableStore`: 0.9.0, on Dannan 0.16.0. What was once called 0.11.0 is 0.9.0. Guarded,
    stamped changes on its slots are refused until 0.10.0; P8.6 as planned uses none (a plain `change`, each value knowing its
    own mark), so 0.9.0 is enough for it.
  - The follower-lag fix (P8.5): 0.10.0, on Dannan 0.16.0 (the maintainer, 2026-12-24, relayed by the coordinator and Dagda:
    "Keep it in 0.10.0"). P8.5 does not land before it: a removal must be seen on another node within about a second (the
    maintainer, 2026-11-14). The bench against Lugh's second node runs once, at that release's gate; Dagda sends its
    first measured figure before then.
  - 0.9.0 is held for keep-both (the maintainer, 2026-12-24, relayed by the coordinator): not tagged until no
    acknowledged register write is dropped when a split heals. A cut-off node's write is answered "Kept, not yet safe";
    a conflicted key refuses a blind write and is settled only by its owner naming versions. So P0's merge to `develop`
    waits longer. Lugh told Dagda (2026-12-24) that from P8.3 it writes one register key from two nodes by design, that
    keep-both suits its merge rules (`docs/architecture.md`, "The stack (P8)"), and what P8.3 needs to know once the
    shape is settled: how the owner reads a conflicted key's versions and names the outcome, whether a merged value
    that is none of the versions may be named (a per-field merge is one), what a read of a conflicted key answers, and
    whether "Kept, not yet safe" reaches the writer. Dagda's second design (its `TODO/2026-12-24-keep-both-design-2.md`,
    accepted by the coordinator) answers the first three: a read answers one value, the entry's greatest register, with
    its siblings beside it; a write to an entry of more than one register is refused with every register shown, and is
    settled by a write naming their tokens, whose value may be none of them; one commit may settle some keys and put
    others, all or nothing. A space founded before 0.9.0 stays later-write-wins until its owner reforms it; one founded
    by 0.9.0 keeps both. Lugh's row, as confirmed to Dagda (2026-12-24): nothing to reform, since 0.8.1 opens a store
    and keeps nothing in it; every space is founded on 0.9.0 or later in the domains `lugh/scope` and `lugh/secrets`;
    writes are versioned, never blind, from every node; keep-both as founded; settled by a fixed rule per kind of
    record, so two nodes settling alike write equal bytes.
  - What P8.3 takes from that (decided 2026-12-24, with the reply): Lugh never acts on a read's value alone where
    siblings are present, because the greatest register may be the one that is not the removal; it applies on a read
    the merge its settle would write. Removed, disabled and revoked stay live values that win over any sibling, so no
    space of Lugh's is `tombstone_wins`. A credential change settles its key and revokes the losing branches' sessions
    in one commit. Dagda corrected the row as written and confirmed the reading of a read (its 3dccd8509).
  - Leases from 0.9.0 (Dagda's notice, 2026-12-24): `Leases::standing` and `release` hold only for the exact lease the
    claim answered with (holder, epoch and claim time), never one built by hand or kept from an earlier claim. Lugh
    calls neither today (read 2026-12-24); what P8 claims keeps the lease from each `acquire` or `take_over` and
    drops the one before.
  - D9 (P8.7): not scheduled; after the rest of Dagda's plan.
  - Sanitized debs `libdagda-asan-dev` (`/opt/dagda/asan`) and `libdagda-tsan-dev` (`/opt/dagda/tsan`), with CMake
    configs and `dagda::test_fixtures`: with Dagda's first release on Dannan 0.16.0, which carries Dannan's
    (`libdannan-asan-dev`, `libdannan-tsan-dev`, `libsha1dc-dev`; Dagda's correction, 2026-12-07). Dagda sends the names when on apt.
  - `DAGDA_BUILD_TOOLS` is no longer a Lugh need (told to Dagda): normal builds link the deb.
- TLS for T.O.M.S sites, or sign-in only at the hub (`docs/architecture.md`): asked 2026-12-08, and the maintainer
  said leave it alone. Not to be raised again unless something forces it.

## Dependencies pinned

| Dependency | `develop` (0.7.0) | `feature/p8` | 0.8.0 | Used by |
|---|---|---|---|---|
| Dannan | 0.12.4, fetched | 0.14.1, linked | 0.14.1 | everything |
| Dagda | 0.5.0, fetched | 0.8.2, linked | 0.8.2 | the tests; the node from P8.1 |
| Lir | 0.2.0, fetched | 0.2.1, linked | 0.2.1, linked | the tests and `lugh::client_topics` only |
| Boost | 1.83 (Debian) | 1.92.0 (Dannan's) | 1.92.0 | everything |

`LUGH_DANNAN_REF`, `LUGH_DAGDA_REF` and `LUGH_LIR_REF` in `CMakeLists.txt`. A pin moves only at a minor release or for a
fix Lugh needs, never for a patch alone (the maintainer, 2026-12-01).

## Standing decisions

- Removing an administrator is final (the maintainer, 2026-12-26, through the coordinator). Each administrator is one record under a random id; a removal
  marker beats any later edit of that id, and Dagda keeps the marker for good; adding the person again makes a new id; other edits stay later-write-wins.
  Reason: otherwise a later edit on a side cut off would bring a removed administrator back.
- **The stack's cluster model governs Lugh's directory** (the maintainer's rulings, 2026-12-25 and 2026-12-26, relayed by the coordinator; this wins over anything
  older below or in the P8 designs). What it changes for Lugh:
  - A node founds only by an explicit act, never by itself; clusters never merge, and there are no forks.
  - A node's own guard on what it holds is part of a merged write, `If-Match: *` included; a real `If-Match` tag, or an outside protocol's
    condition, is decided. Merged objects take `If-Held`.
  - A unique name is accepted at once and confirmed when decided, the loser kept under a marked name. This replaces the decision of 2026-11-13 that both are
    refused until renamed. A POSIX number is given when a majority is in reach.
  - People, groups and applications get random ids, genesis's own included, because constant ids made two foundings' `root` one person.
  - One number on two live records, after decided state was lost: the older account keeps it, the lower id breaking a tie; the other gets a new
    number, logged and audited (the maintainer, 2026-12-26), because two people with one number have each other's files.
  - A rename not yet decided shows the new name, marked `name_unconfirmed`, and keeps the old claim until then. Built so; it stands unless Dannan objects.
  - Joining two accounts needs proof from both people; an administrator may only rename or remove.
  - A code whose outcome is not known is spent: the sign-in is refused and a new code asked for.

- **The admin is the plugin** (2026-12-25, the coordinator on the maintainer's ruling; the maintainer may overrule): the account page leaves the
  dashboard, since a user's app is never a Tir Admin plugin; the standalone admin is the library's shared host and no project writes its
  own; `recover` stays the way in when sign-on is broken, since it does not depend on the console. Nobody signs in by
  pasting a token (the maintainer, 2026-12-13): the shared host offers the service's password session and Lugh, no page has a token
  field or a token in its files, and configured tokens are for programs. `oauth.issuer` stays a full
  URL, being the issuer's identity and what passkeys are bound to, and redirect URIs are registration data.

- **`HttpsKeySource::stop()` ends the use of what it was lent** (2026-12-25): the verifier, the client and the clock are used only under its lock
  and while it runs. Shared ownership was the other choice; a host lends an `Https` and a clock it cannot always share, and a stop
  that returns before use has ended is a trap for each host.

- **`TokenSource` has two locks** (2026-12-25): one held while the host's client or clocks are used, so that `stop()` can end that use,
  and one for the token, so that `current()` never waits for a request's signature. One request at a time, across a stop and a
  start. Its log remembers a fault for each issuer apart, since the tries go round them and one shared reason would log each try.

- **The client library's key log** (2026-12-25, asked for by the coordinator): the logger is an optional setting the host hands in,
  so a service already wiring the verifier still compiles, at the price that a host which gives none stays silent, which both
  guides say. One line a change of state, never one a request; a changed reason is a change of state; a failure after `stop()` is not
  reported, since the host asked for the end.
- **Headers over the limit are answered `431` and the connection closed** (2026-12-25), as `413` is for a body. If much more is still
  on its way at the close the client may see a reset instead; accepted, for a proxy's own buffer bounds it.
- **Admin apis stay on plain bearer tokens in P0** (2026-12-25). P0 changes nothing here: a token is bound only where the
  application's `sender_constraint` says so or its client sends a proof. No service accepts a bound token today and the console has
  no DPoP. If it is wanted later, the check belongs once in Dannan's admin kit, with a plan first.
- **No hybrid token signature** (2026-12-25, agreed with the coordinator): one signature a token, both keys published, and a switch
  for each application and api, so ordinary JWT verifiers go on reading them.

- Law 2 as reworded (2026-12-25, the maintainer's "Carry it as written", through the coordinator): background work always has a
  reserved share, all of an idle node, rising with its backlog to a bound; the loader has its own; the shares are documented options
  and never zero. What Lugh does not meet yet is the first item under "Open, owned by Lugh".
- P8.3's design (2026-12-24, `2026-12-24-p83-directory.md`, with the reasons): fields carry stamps and merge one by one; disabled
  and enrolled are pairs of stamps, so an enable undoes only the disabling it saw; the API's version is a digest of the
  record; POSIX numbers are given under a short majority lease, because a register's condition binds one node's view only;
  a change short of a majority is answered as made but not yet safe. Genesis has no lease (2026-12-24): `root`, `administrators` and the membership have fixed ids, so two nodes initialised apart merge
  into one root, where random ids would leave two ambiguous ones and lock everyone out. `init` starts the node, and is refused on a
  node told of peers. P8.3 installs no `ScopeSource`: without one, only the cluster's nodes may write, as these spaces want.
- P8.3, how a change is written (2026-12-24, the design's section 4): it reads its key first, for Dagda's tokens name a register's
  bytes and cannot be made from the view; a refused commit is read and applied again, one path for every kind of conflict.
- P8.3, the port's write side (2026-12-24): a key is read at a head the caller names, so all the keys of one change are read at one
  moment and the adapter needs no clock to share out a deadline; `refused` is a fault of its own, so a caller can tell that nothing
  was written from a change that may yet be made.
- P8.3, step 3's tests (2026-12-24, the design's section 7): the directory's faults are made in its space and no longer in the store's
  tables, since reads come from the view; and the fresh caught-up query joins the port at step 5, not step 3, because one node
  has nobody to catch up with.
- P8.3 goes before P8.2 (2026-12-24): P8.2 puts codes, device grants and replay caches in a node-local space, redeemable only where
  they were issued, and whether that stays is with the maintainer. Built first, it may be thrown away. P8.3 depends on nothing
  of it, and the live directory waits on P8.3.
- The admin kit's parts are not written in Lugh ahead of Dannan 0.16.0 (2026-12-24, on the plugin's raised priority): CORS,
  the manifest's route and the common routes are Dannan's, and code of Lugh's own for them would be duplicated and thrown
  away at the repin. What can go ahead is built against Dannan's `develop` on a feature branch, as the standing rule allows.
- Behind the live proxy the issuer's TLS ends at the proxy, which sends the client's address on and connects to Lugh again
  over TLS (2026-12-24): 0.8.1 reads no PROXY protocol, so a connection passed through whole would give every client the
  proxy's address, and the back-off and the limit by address would be shared by everyone.
- The keyring's re-seal (2026-12-24):
  - A sealing again that cannot be saved fails the start. Going on with the keyring in memory would leave the file for a
    release that no longer has the earlier derivation (Dannan keeps it through 0.16.x, to read with), where it would not open at all.
  - No copy of the earlier file is kept beside it: the file is replaced whole, the data keys are the same, and a custody
    already upgraded cannot go back to the release that sealed it.
  - So every install starts once on the crypto release, on Dannan 0.16.0, before any release on Dannan 0.17.0; the changelog and the packaging document say so.
- Lir's pins are written when its branch carries 0.3.0, not before (2026-12-24): until then `find_package` at that number
  would not match the private prefix the branch is built into.
- For the first console on the live nodes Lugh recommends its own issuer host with the token endpoint also presented under
  the console's host by the proxy, over one host for both (2026-12-24): the issuer and the host the passkeys bind to outlive
  the console's address, and Lugh's own dashboard is at `/` of the issuer's host. The maintainer chooses; both are put.
- The crypto update keeps what a live node holds (2026-12-23, from reading Dannan 0.15.0 and Dagda's 0.9.0 on `develop`; nothing is
  written yet):
  - The key Lugh gives Dagda for its stored state stays on the 0.8 derivation through 0.9.0, as Dagda's own does: the cluster key
    file is loaded a second time under the version 1 labels with the SHA-256 adapters, and the storage key derived from that. The
    version 2 cluster key would give another key and the state would not open; the move is one way. The cut goes with Dagda 0.10.0.
  - The keyring's key moves to the version 2 derivation (HKDF-SHA384). Opening tries it, and when the keyring does not open under
    it, the version 1 derivation, then seals the keyring again under version 2 at once: Dannan keeps its version 1 derivation
    through 0.16.x only, so the re-sealing has to happen in Lugh's release on 0.16.0. Tests first.
  - A version 1 custody file is refused at open until the operator runs `dannan-custody upgrade` with the service stopped: the
    release notes and the upgrade document say so, and the package does not start a node whose custody is version 1 silently.
  - The browser and LDAP listeners serve an operator's ECDSA certificate and classical groups only under named Relaxations, each
    with its `refuse` setting; TLS 1.2 for LDAP only under its own (ruled 2026-12-10). Outbound calls to WebPKI servers the same.
  - `lugh::client::HttpsClient` takes a clock and the TLS tuning from its caller: a change to the shipped client library's
    constructor, to be said in `CHANGELOG.md` and `docs/client.md`, and told to its users through the coordinator when it lands.
  - Dannan 0.15.0 keeps `identity/crypto.h` and `identity/signing.h` unchanged, so the repin (step 1) and the move of Lugh's own
    crypto onto the Suite's ports (step 2) stay separate commits.
  - The root builds Lugh's own log sink from `log.format` and `log.level`, beside the helper's (2026-12-24): the helper keeps
    its sink to itself (`Program` and `Context` give a scoped logger only) and Lugh's components take a sink. Both write a whole
    line to stderr in one write, so lines do not tear. Moving the components to scoped loggers is not part of the repin.
  - The Relaxations are settings of the root, not fields of `Config` (2026-12-24): `tls.relaxations.<name>.refuse` for
    `browser.certificate`, `browser.groups`, `mtls.certificate`, `mtls.groups`, `mtls.peer` (a client's own certificate),
    `ldap.certificate`, `ldap.groups`, `outbound.peer` and `outbound.groups`. A refused
    groups Relaxation offers the Suite's groups alone; a refused certificate Relaxation with a classical certificate stops the
    listener at its build, and the error says so. Each classical thing taken is one WARN a connection, which is Dannan's rule.
  - `lugh::client::HttpsClient` and `RelyingParty` also take the environment (2026-12-24): Dannan 0.15.0 reads the system's roots
    through it, and refuses an empty bundle path, which was how the client asked for them.
  - The Relaxations' names and what each allows are written once, in `ConfigLoader::relaxations()`; the root asks
    `ConfigLoader::relaxation(settings, name)` (2026-12-24). The loader declares the settings and the root uses them, so two
    lists would drift.
  - The tests share one fixture, `lugh/test/fixtures/test_host.h`: the adapters a test may make for itself and a TLS tuning that
    takes the tests' ECDSA certificates, over Dannan's own `classical_tuning()` fixture (2026-12-24).
  - The IoC check also refuses, outside the root and the adapters, Dannan's file system and environment adapters and any
    concrete cryptography (`StandardSuite`, the EVP adapters, `SystemEntropy`) (2026-12-24): at 0.15.0 those are things a root
    builds, as the clocks already were.
  - The Lir package pins in `debian/control` and the CI workflows stay at 0.2.1 until Lir's release on Dannan 0.15.0 has a
    number (2026-12-24); they move before the branch merges.
- A gate includes one run with `char` signed (2026-12-11). The build nodes are arm64, where `char` is unsigned, and x86-64 is served
  too: a comparison of a `char` with a byte of 0x80 or more differs between them, and no node build shows it. Lugh's own code was read
  for it that day and nothing was found. Dannan 0.9.0 to 0.14.2 has such a fault in moving a slot between replica sets, on machines
  with signed `char`: nothing of Lugh's 0.8.x proposes a slot, but P8 puts UTF-8 names and binary ids there, so P8 needs a Dannan
  release with the mend.

- P0 outranks everything. The build cluster's priority (the maintainer, 2026-12-07; superseded by 2026-12-24's above): Dannan (0.15.0 first), Ilmarinen,
  Dagda, Manannan. Lugh is not a priority session. Tir ML keeps 1 core per node.
- A minor or patch release is tagged as soon as its full gate passes, without asking (the maintainer, 2026-12-07); the
  tag is reported to the coordinator and the debs staged to the apt repository's `incoming`.
- Dagda is pinned to the exact patch (`>= 0.8.2, << 0.8.3~`), the runtime package being `libdagda0.8.2`; 0.8.1, never
  packaged, is skipped (Dagda, 2026-12-08).
- A build never prefers a node: wait with `--any` and build cold where granted (the coordinator, 2026-12-08). Take a
  claim alone and start the job only once it reads taken.
- Every gate runs on the build cluster, on arm64; hosted CI is never a gate. The maintainer asked for amd64 builds of
  every package (2026-12-10), which ends "arm64 only for now".
- Dependencies are linked, never copied in: installed packages or a sibling's install prefix, by `find_package`, pinned
  by version (the maintainer, 2026-12-07). Sanitizer and fuzz builds link only sanitized debs, and clone the siblings
  from source at the same pins until those exist (the coordinator's ruling). Copied sources duplicate the owner's code
  and drift from its releases.
- GitHub CI runs on pushes to `develop` and `main` only, and passes (the maintainer, 2026-12-10). GCC builds on x86-64 and
  arm64, the rest on arm64. A repin reaches GitHub's `develop` only once its packages are on apt for both.
- The stack built on Dannan and Dagda is named the Tir stack (the maintainer, 2026-12-10, relayed by Dannan's session).
  The name changes no package, namespace, repository or version. The documents use it on `develop`, after 0.8.0's commit.
- Every project carries an `LLMS.yaml` at its root, committed with its next release; Lugh's is 0.8.0 (the maintainer,
  2026-12-10, relayed by the coordinator). It is a document: not installed, and not in CMake, the suite or a script.
  Keep it true when an interface, a standard, a package or a document it names changes.
  Anything the schema could usefully carry goes to the LLMS.yaml session by message, with an example and who would use
  it, for the maintainer to review; until then a field of our own begins with `x-`, and no work waits on an answer.
  It refers and does not contain, at most 1 MB (the maintainer, 2026-12-10); ours is 28 kB and need not shrink.
  Optional after 0.8.0: the long conformance notes moved to `docs/oauth.md` and pointed to. The sign-in pages'
  reference it lacked is `docs/signin.md` (2026-12-11).
- Before every release, patches included, `LLMS.yaml` is updated and rationalised, and no tag is cut until it is (the maintainer,
  2026-12-10): read it whole against the code, documents and packages; cut what repeats a document; every path and link
  resolves; validate; say in the release report that it was done. It names another project only if that project is public.
  `../lir-develop-cluster/build/llms-yaml-order.md`, "Before every release". From the release after 0.8.0.
  That release also takes up the format's 0.7.0 (the coordinator, 2026-12-10): links between projects, `identifier` on
  standards, `project.checked_against` and the checker; the seven points at the end of the same file, and
  `../LLMS.yaml/docs/specification.md`, section 5.6.
- The forge holds every commit GitHub has, and a branch completely merged on both servers is deleted from both (the
  maintainer, 2026-12-10), its name and tip recorded in `COMPLETED.md` first. Part of every merge from now on
  (`../lir-develop-cluster/build/branches-order.md`). A squash-merged branch is reported, not deleted.
- 0.8.0's coverage and tidy results stand at 8af733f as long as only documents and the plan differ from there to the
  tag (the coordinator, 2026-12-10): neither reads them.
- The caught-up health check on Dagda's `CaughtUpTracker` (`dagda/heads/caught_up.h`) moves from P8.1 to P8.3
  (2026-12-07): P8.1 opens no space and P8.2's is node-local, so there is nothing replicated to watch until
  `lugh/scope`; there the watch drives readiness, and a fresh query gates genesis, POSIX numbers and unique names.
- Dependants items 2 (principal events) and 3 (Kvasir's app-password verification) come after P8.1 (the coordinator,
  2026-12-07). Kvasir's plan calls them items 2 and 3; "B1" to "B3" in this plan are IoC breaches only.
- P8.2 opens no space on a Dagda below 0.8.5 (2026-12-11). From 0.8.1 the collector can delete live data in a store that
  0.5.0 first wrote (`../lir-develop-cluster/build/dagda-collector-order.md`). No Lugh store is concerned: 0.8.0 is the first
  release to open one, with 0.8.2, and it keeps nothing there; node-c's test service is 0.6.0, without Dagda.
- No removal that matters for access rests on a Dagda tombstone alone (2026-12-11, the coordinator's notice): a removed
  account, key, application or grant and a revoked token are written as a live value that says so, and kept. A node started on
  state older than a register space's tombstone window (30 days by default), restored or long off, can otherwise bring the
  removed entry back, if it also has commits its peers never saw, with no refusal and no warning. Found by reading, not run; true of every Dagda with such spaces, 0.8.5
  included, the fix planned for 0.8.6. P8.2's space is node-local and what it holds expires in minutes to hours, so this
  binds from P8.3 on. Such a node must also not answer before it has caught up (P8.3's health check). Once 0.8.6 is out, look
  again at whether the values may be dropped. A node's store is never emptied for this without asking the coordinator:
  before 0.8.6 an empty node is not refilled with everything.
- P8.3, which keeps accounts and keys, waits for Dagda 0.8.6; P8.2 may start on 0.8.5 (the coordinator, 2026-12-11). Up to
  0.8.5 a node restored from a backup reuses commit numbers its peers have already seen from it, and can lose acknowledged
  writes without a log line, a "removed" value among them. Dagda's restore cases have since run and show it: such a node
  loses its own and its peers' acknowledged writes, in register spaces too; 0.8.6 brings the guard. A remedy until then, not tried: an
  empty file `author-chain-broken` in each space's directory under `heads/` before the restored node first starts.
- Dagda runs the collector, always; Lugh never runs a collector, sweep or deletion pass over Dagda's objects (the
  maintainer, 2026-12-07, relayed by Dagda). What Lugh keeps from P8.2 on is named in a register's refs or held by a
  claim; anything else persisted becomes collectable after the grace period.
- At a start the keyring is opened before the Dannan node is built (`before_start`), and the node is given the source
  custody was opened under unless `cluster.custody.*` names one: Dagda refuses a node without custody, a passphrase is
  typed once, and a keyring that cannot be opened exits 1. Accepted cost: custody is opened twice, so a passphrase
  install runs Argon2id twice at start (P8.1 commit 4, 2026-12-07).
- No special-case code for a single node: every project is a leaderless, multi-master soft cluster (2026-11-20).
- No duplicated functionality: the deepest shared dependency owns a piece; when a dependency's release adds what Lugh
  wrote itself, Lugh moves onto it.
- Configuration is YAML through `dannan::config`, flags and `LUGH_` variables as overrides.
- Coverage stopped near 94% of branches, the rest in `docs/coverage.md`, with no seams added to reach more (2026-12-01).
- GoogleTest for all C++ tests; the admin React uses Vitest. Tests run once; one that fails at random is a bug.
- Gates (2026-12-01): the full matrix only for a minor release, once; a patch or branch gets a release build and the
  suite on the cluster (no hosted CI since 2026-12-07). Lugh keeps ASan and TSan once per phase. Long jobs run in the
  background with one wake-up. No builds on the workstation; how to reach the nodes is in the gitignored
  `CLAUDE.local.md`.
- Branches: features squash-merge into `develop`; a long-lived branch takes `develop` by merge; nothing pushed is rebased
  or force-pushed unless the maintainer asks. Main and release tags are pushed once a gate is green; the package is
  built from the tag, and adding it to the apt repository is the maintainer's. The forge mirror takes every push.
- Versions in full, `x.y.z`, everywhere but Debian ranges.
- Nothing identifying in tracked files or commit messages (the history was scrubbed 2026-11-20).
- The sealed store, keyring, `Files`, `Console` and the start-up stay coroutines and frozen until Dagda carries Lugh's
  spaces, then are deleted.
- Lugh's domains are `lugh/scope` (every node) and `lugh/secrets` (Lugh nodes); TOTP and recovery codes become agreement
  registers, failing closed on a minority side (2026-11-15).
- **Any number of nodes** (the maintainer, 2026-12-24, relayed by the coordinator): "All projects that store data need to be: any
  number of nodes. nodes can come and go. nodes add redundancy and capacity. No node special, no (permanent) role special."
  Lugh's audit, from the code: one node today, so none of it holds yet; P8.2 to P8.6 bring all but the two points below.
  - P8.6's agreement registers take Dannan's `Admission` (0.15.0), so the nodes that vote follow joins and leaves.
  - Open, with the maintainer through the coordinator; P8's design does not change until the answer, and nothing before P8.5
    waits on it. (1) Capacity: the maintainer added that "there are valid cases for full replication", so small data every
    node reads (settings, applications, groups, scopes, signing keys) stays whole on every node. What grows does not fit
    that: users with their credentials and factors, sessions, refresh tokens, the audit log. P8 keeps those whole too.
    Suggested: names of spaces and keys that can be partitioned later, and no wait for placement. (2) Codes, refresh token
    rotation, device codes and challenges are redeemed only where they were issued, so a node that leaves takes them with
    it. Suggested: change that design before P8.5.
- `lugh_client` links Dannan and knows nothing of Lir; Lir's MQTT permissions are Lugh topic scopes.
- WebAuthn is offered only when `oauth.issuer` is set, whose host is the RP ID.
- Passwords carry no promise about their characters, ever.
- The synchronous `Result` returns (the config loader, the record codecs) stay, per `CONTRIBUTING.md`'s errors rule.

## Documents

Live: `2026-11-13-p8-plan.md` (P8 and its rulings), `2026-11-13-lugh-needs-of-the-stack.md`, `2026-11-20-dependants.md`,
`2026-11-15-principal-events.md`, `../dagda/TODO/2026-11-03-stack.md`. The rest under `TODO/` are the design record of
finished phases, cited by source comments. `docs/` holds the design (`architecture.md`) and the manuals.

## Phases

P1 to P7, P9 to P12 done. P8 (the cluster on the stack): P8.0 done, P8.1 done (ships in
0.8.0), P8.3, P8.4 and P8.6 on Dagda 0.9.0, P8.5 on 0.10.0, P8.2 after the answer on codes, P8.7 waits on Dagda. P13 (SSO rollout: the maintainer's own services, T.O.M.S, AthenaSIP admin, Macha) not started.
