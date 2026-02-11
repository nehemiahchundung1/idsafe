;; IDSafe - Digital Identity Registry for Displaced Persons
;; A comprehensive blockchain-based identity management system

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-status (err u104))
(define-constant err-expired (err u105))
(define-constant err-not-verifier (err u106))
(define-constant err-paused (err u107))
(define-constant err-invalid-input (err u108))
(define-constant err-insufficient-verifications (err u109))
(define-constant err-recovery-pending (err u110))

;; Identity status codes
(define-constant status-active u1)
(define-constant status-suspended u2)
(define-constant status-revoked u3)
(define-constant status-pending u4)

;; Credential types
(define-constant credential-birth-certificate u1)
(define-constant credential-education u2)
(define-constant credential-employment u3)
(define-constant credential-health u4)
(define-constant credential-residence u5)

;; Data Variables
(define-data-var contract-paused bool false)
(define-data-var identity-counter uint u0)
(define-data-var credential-counter uint u0)
(define-data-var verifier-counter uint u0)
(define-data-var min-verifications-required uint u2)

;; Data Maps

;; Identity registry - stores core identity information
(define-map identities
  principal
  {
    identity-id: uint,
    full-name-hash: (buff 32),
    date-of-birth-hash: (buff 32),
    biometric-hash: (buff 32),
    status: uint,
    verification-level: uint,
    created-at: uint,
    updated-at: uint,
    verified-by-count: uint
  }
)

;; Credentials - individual documents/claims
(define-map credentials
  uint
  {
    credential-id: uint,
    holder: principal,
    credential-type: uint,
    issuer: principal,
    data-hash: (buff 32),
    issued-at: uint,
    expires-at: uint,
    revoked: bool,
    revoked-at: (optional uint)
  }
)

;; Credential ownership index
(define-map holder-credentials
  { holder: principal, index: uint }
  uint
)

;; Track how many credentials each holder has
(define-map holder-credential-count
  principal
  uint
)

;; Verifiers - authorized entities that can verify identities
(define-map verifiers
  principal
  {
    verifier-id: uint,
    authorized: bool,
    reputation-score: uint,
    verifications-completed: uint,
    registered-at: uint
  }
)

;; Verification records - track who verified which identity
(define-map verifications
  { identity: principal, verifier: principal }
  {
    verified-at: uint,
    verification-notes-hash: (buff 32)
  }
)

;; Access permissions - control who can view identity data
(define-map access-permissions
  { identity: principal, accessor: principal }
  {
    granted-at: uint,
    expires-at: uint,
    access-level: uint
  }
)

;; Recovery contacts - trusted contacts for account recovery
(define-map recovery-contacts
  { identity: principal, contact: principal }
  {
    added-at: uint,
    active: bool
  }
)

;; Recovery requests - pending recovery operations
(define-map recovery-requests
  principal
  {
    requested-by: principal,
    requested-at: uint,
    approvals: uint,
    required-approvals: uint,
    executed: bool
  }
)

;; Activity logs - audit trail
(define-map activity-logs
  { identity: principal, log-index: uint }
  {
    action: (string-ascii 50),
    performed-at: uint,
    performed-by: principal
  }
)

;; Track activity log count per identity
(define-map activity-log-count
  principal
  uint
)

;; Read-only functions

(define-read-only (get-identity (user principal))
  (ok (map-get? identities user))
)

(define-read-only (get-credential (credential-id uint))
  (ok (map-get? credentials credential-id))
)

(define-read-only (get-holder-credential (holder principal) (index uint))
  (ok (map-get? holder-credentials { holder: holder, index: index }))
)

(define-read-only (get-holder-credential-count (holder principal))
  (ok (default-to u0 (map-get? holder-credential-count holder)))
)

(define-read-only (get-verifier (verifier principal))
  (ok (map-get? verifiers verifier))
)

(define-read-only (is-verified-by (identity principal) (verifier principal))
  (ok (is-some (map-get? verifications { identity: identity, verifier: verifier })))
)

(define-read-only (get-verification (identity principal) (verifier principal))
  (ok (map-get? verifications { identity: identity, verifier: verifier }))
)

(define-read-only (has-access (identity principal) (accessor principal))
  (let
    (
      (permission (map-get? access-permissions { identity: identity, accessor: accessor }))
      (current-time stacks-block-height)
    )
    (ok (match permission
      perm (< current-time (get expires-at perm))
      false
    ))
  )
)

(define-read-only (get-access-permission (identity principal) (accessor principal))
  (ok (map-get? access-permissions { identity: identity, accessor: accessor }))
)

(define-read-only (get-recovery-contact (identity principal) (contact principal))
  (ok (map-get? recovery-contacts { identity: identity, contact: contact }))
)

(define-read-only (get-recovery-request (identity principal))
  (ok (map-get? recovery-requests identity))
)

(define-read-only (get-activity-log (identity principal) (log-index uint))
  (ok (map-get? activity-logs { identity: identity, log-index: log-index }))
)

(define-read-only (get-activity-log-count (identity principal))
  (ok (default-to u0 (map-get? activity-log-count identity)))
)

(define-read-only (is-contract-paused)
  (ok (var-get contract-paused))
)

(define-read-only (get-identity-counter)
  (ok (var-get identity-counter))
)

(define-read-only (get-credential-counter)
  (ok (var-get credential-counter))
)

(define-read-only (get-min-verifications)
  (ok (var-get min-verifications-required))
)

;; Private helper functions

(define-private (is-authorized-verifier (verifier principal))
  (match (map-get? verifiers verifier)
    verifier-data (get authorized verifier-data)
    false
  )
)

(define-private (log-activity (identity principal) (action (string-ascii 50)))
  (let
    (
      (current-count (default-to u0 (map-get? activity-log-count identity)))
    )
    (map-set activity-logs
      { identity: identity, log-index: current-count }
      {
        action: action,
        performed-at: burn-block-height,
        performed-by: tx-sender
      }
    )
    (map-set activity-log-count identity (+ current-count u1))
    (ok true)
  )
)

;; Public functions

;; Register a new identity
(define-public (register-identity 
  (full-name-hash (buff 32))
  (date-of-birth-hash (buff 32))
  (biometric-hash (buff 32)))
  (let
    (
      (caller tx-sender)
      (current-id (var-get identity-counter))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-none (map-get? identities caller)) err-already-exists)
    (asserts! (> (len full-name-hash) u0) err-invalid-input)
    
    (map-set identities caller {
      identity-id: current-id,
      full-name-hash: full-name-hash,
      date-of-birth-hash: date-of-birth-hash,
      biometric-hash: biometric-hash,
      status: status-pending,
      verification-level: u0,
      created-at: burn-block-height,
      updated-at: burn-block-height,
      verified-by-count: u0
    })
    
    (var-set identity-counter (+ current-id u1))
    (unwrap-panic (log-activity caller "identity-registered"))
    (ok current-id)
  )
)

;; Update identity information
(define-public (update-identity
  (full-name-hash (buff 32))
  (date-of-birth-hash (buff 32))
  (biometric-hash (buff 32)))
  (let
    (
      (caller tx-sender)
      (identity (unwrap! (map-get? identities caller) err-not-found))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (not (is-eq (get status identity) status-revoked)) err-invalid-status)
    
    (map-set identities caller
      (merge identity {
        full-name-hash: full-name-hash,
        date-of-birth-hash: date-of-birth-hash,
        biometric-hash: biometric-hash,
        updated-at: burn-block-height
      })
    )
    
    (unwrap-panic (log-activity caller "identity-updated"))
    (ok true)
  )
)

;; Issue a credential to an identity holder
(define-public (issue-credential
  (holder principal)
  (credential-type uint)
  (data-hash (buff 32))
  (valid-duration uint))
  (let
    (
      (issuer tx-sender)
      (current-cred-id (var-get credential-counter))
      (holder-count (default-to u0 (map-get? holder-credential-count holder)))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-some (map-get? identities holder)) err-not-found)
    (asserts! (is-authorized-verifier issuer) err-not-verifier)
    (asserts! (> valid-duration u0) err-invalid-input)
    
    (map-set credentials current-cred-id {
      credential-id: current-cred-id,
      holder: holder,
      credential-type: credential-type,
      issuer: issuer,
      data-hash: data-hash,
      issued-at: burn-block-height,
      expires-at: (+ burn-block-height valid-duration),
      revoked: false,
      revoked-at: none
    })
    
    (map-set holder-credentials
      { holder: holder, index: holder-count }
      current-cred-id
    )
    
    (map-set holder-credential-count holder (+ holder-count u1))
    (var-set credential-counter (+ current-cred-id u1))
    (unwrap-panic (log-activity holder "credential-issued"))
    (ok current-cred-id)
  )
)

;; Revoke a credential
(define-public (revoke-credential (credential-id uint))
  (let
    (
      (credential (unwrap! (map-get? credentials credential-id) err-not-found))
      (caller tx-sender)
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (or 
      (is-eq caller (get issuer credential))
      (is-eq caller contract-owner)
    ) err-unauthorized)
    (asserts! (not (get revoked credential)) err-invalid-status)
    
    (map-set credentials credential-id
      (merge credential {
        revoked: true,
        revoked-at: (some burn-block-height)
      })
    )
    
    (unwrap-panic (log-activity (get holder credential) "credential-revoked"))
    (ok true)
  )
)

;; Verify an identity (by authorized verifier)
(define-public (verify-identity
  (identity principal)
  (verification-notes-hash (buff 32)))
  (let
    (
      (verifier tx-sender)
      (identity-data (unwrap! (map-get? identities identity) err-not-found))
      (verifier-data (unwrap! (map-get? verifiers verifier) err-not-verifier))
      (current-verifications (get verified-by-count identity-data))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (get authorized verifier-data) err-not-verifier)
    (asserts! (is-none (map-get? verifications { identity: identity, verifier: verifier })) err-already-exists)
    
    (map-set verifications
      { identity: identity, verifier: verifier }
      {
        verified-at: burn-block-height,
        verification-notes-hash: verification-notes-hash
      }
    )
    
    (let
      (
        (new-verification-count (+ current-verifications u1))
        (new-status (if (>= new-verification-count (var-get min-verifications-required))
          status-active
          status-pending
        ))
      )
      (map-set identities identity
        (merge identity-data {
          verified-by-count: new-verification-count,
          status: new-status,
          verification-level: new-verification-count,
          updated-at: burn-block-height
        })
      )
      
      (map-set verifiers verifier
        (merge verifier-data {
          verifications-completed: (+ (get verifications-completed verifier-data) u1)
        })
      )
      
      (unwrap-panic (log-activity identity "identity-verified"))
      (ok true)
    )
  )
)

;; Grant access permission to another party
(define-public (grant-access
  (accessor principal)
  (duration uint)
  (access-level uint))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-some (map-get? identities caller)) err-not-found)
    (asserts! (> duration u0) err-invalid-input)
    
    (map-set access-permissions
      { identity: caller, accessor: accessor }
      {
        granted-at: burn-block-height,
        expires-at: (+ burn-block-height duration),
        access-level: access-level
      }
    )
    
    (unwrap-panic (log-activity caller "access-granted"))
    (ok true)
  )
)

;; Revoke access permission
(define-public (revoke-access (accessor principal))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-some (map-get? access-permissions { identity: caller, accessor: accessor })) err-not-found)
    
    (map-delete access-permissions { identity: caller, accessor: accessor })
    (unwrap-panic (log-activity caller "access-revoked"))
    (ok true)
  )
)

;; Add recovery contact
(define-public (add-recovery-contact (contact principal))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-some (map-get? identities caller)) err-not-found)
    (asserts! (not (is-eq caller contact)) err-invalid-input)
    
    (map-set recovery-contacts
      { identity: caller, contact: contact }
      {
        added-at: burn-block-height,
        active: true
      }
    )
    
    (unwrap-panic (log-activity caller "recovery-contact-added"))
    (ok true)
  )
)

;; Remove recovery contact
(define-public (remove-recovery-contact (contact principal))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (is-some (map-get? recovery-contacts { identity: caller, contact: contact })) err-not-found)
    
    (map-delete recovery-contacts { identity: caller, contact: contact })
    (unwrap-panic (log-activity caller "recovery-contact-removed"))
    (ok true)
  )
)

;; Suspend identity (owner or verifier only)
(define-public (suspend-identity (identity principal))
  (let
    (
      (caller tx-sender)
      (identity-data (unwrap! (map-get? identities identity) err-not-found))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (or
      (is-eq caller contract-owner)
      (is-authorized-verifier caller)
    ) err-unauthorized)
    (asserts! (is-eq (get status identity-data) status-active) err-invalid-status)
    
    (map-set identities identity
      (merge identity-data {
        status: status-suspended,
        updated-at: burn-block-height
      })
    )
    
    (unwrap-panic (log-activity identity "identity-suspended"))
    (ok true)
  )
)

;; Reactivate identity
(define-public (reactivate-identity (identity principal))
  (let
    (
      (caller tx-sender)
      (identity-data (unwrap! (map-get? identities identity) err-not-found))
    )
    (asserts! (not (var-get contract-paused)) err-paused)
    (asserts! (or
      (is-eq caller contract-owner)
      (is-authorized-verifier caller)
    ) err-unauthorized)
    (asserts! (is-eq (get status identity-data) status-suspended) err-invalid-status)
    
    (map-set identities identity
      (merge identity-data {
        status: status-active,
        updated-at: burn-block-height
      })
    )
    
    (unwrap-panic (log-activity identity "identity-reactivated"))
    (ok true)
  )
)

;; Admin functions

;; Register a new verifier
(define-public (register-verifier (verifier principal))
  (let
    (
      (current-verifier-id (var-get verifier-counter))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? verifiers verifier)) err-already-exists)
    
    (map-set verifiers verifier {
      verifier-id: current-verifier-id,
      authorized: true,
      reputation-score: u100,
      verifications-completed: u0,
      registered-at: burn-block-height
    })
    
    (var-set verifier-counter (+ current-verifier-id u1))
    (ok current-verifier-id)
  )
)

;; Deauthorize a verifier
(define-public (deauthorize-verifier (verifier principal))
  (let
    (
      (verifier-data (unwrap! (map-get? verifiers verifier) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set verifiers verifier
      (merge verifier-data { authorized: false })
    )
    
    (ok true)
  )
)

;; Update verifier reputation
(define-public (update-verifier-reputation (verifier principal) (new-score uint))
  (let
    (
      (verifier-data (unwrap! (map-get? verifiers verifier) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set verifiers verifier
      (merge verifier-data { reputation-score: new-score })
    )
    
    (ok true)
  )
)

;; Set minimum verifications required
(define-public (set-min-verifications (new-min uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> new-min u0) err-invalid-input)
    (var-set min-verifications-required new-min)
    (ok true)
  )
)

;; Pause contract
(define-public (pause-contract)
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set contract-paused true)
    (ok true)
  )
)

;; Unpause contract
(define-public (unpause-contract)
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set contract-paused false)
    (ok true)
  )
)

;; title: identity-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

