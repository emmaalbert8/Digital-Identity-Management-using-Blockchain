;; Digital Identity Management using Blockchain
;; Self-sovereign identity system with verifiable credentials

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-unauthorized (err u202))
(define-constant err-already-exists (err u203))
(define-constant err-invalid-data (err u204))
(define-constant err-credential-expired (err u205))
(define-constant err-credential-revoked (err u206))
(define-constant err-not-verified (err u207))
(define-constant err-identity-locked (err u208))
(define-constant err-invalid-issuer (err u209))
(define-constant err-claim-exists (err u210))

;; Data Variables
(define-data-var identity-counter uint u0)
(define-data-var credential-counter uint u0)
(define-data-var claim-counter uint u0)
(define-data-var verification-counter uint u0)

;; Identity Status
;; 1 = Active
;; 2 = Suspended
;; 3 = Revoked
;; 4 = Pending Verification

;; Credential Types
;; 1 = Government ID
;; 2 = Education
;; 3 = Employment
;; 4 = Professional License
;; 5 = Healthcare
;; 6 = Financial
;; 7 = Social

;; Digital Identity Registry
(define-map identities
    { identity-id: uint }
    {
        owner: principal,
        did: (string-ascii 100),
        created-at: uint,
        updated-at: uint,
        status: uint,
        verification-level: uint,
        metadata-hash: (string-ascii 64),
        recovery-address: (optional principal),
        is-verified: bool
    }
)

;; Map principal to identity ID
(define-map principal-to-identity
    { owner: principal }
    { identity-id: uint }
)

;; Personal Information (encrypted hashes)
(define-map personal-info
    { identity-id: uint }
    {
        full-name-hash: (string-ascii 64),
        date-of-birth-hash: (string-ascii 64),
        email-hash: (string-ascii 64),
        phone-hash: (string-ascii 64),
        address-hash: (string-ascii 64),
        nationality: (string-ascii 50),
        biometric-hash: (optional (string-ascii 64))
    }
)

;; Verifiable Credentials
(define-map credentials
    { credential-id: uint }
    {
        identity-id: uint,
        credential-type: uint,
        issuer: principal,
        subject: principal,
        issue-date: uint,
        expiry-date: uint,
        credential-hash: (string-ascii 64),
        is-revoked: bool,
        revocation-date: (optional uint),
        verification-method: (string-ascii 100)
    }
)

;; Track credentials per identity
(define-map identity-credentials
    { identity-id: uint, credential-id: uint }
    { 
        credential-type: uint,
        is-active: bool 
    }
)

;; Track credential count per identity
(define-map credential-count
    { identity-id: uint }
    { count: uint }
)

;; Claims - Specific attributes about identity
(define-map claims
    { claim-id: uint }
    {
        identity-id: uint,
        claim-type: (string-ascii 50),
        claim-value-hash: (string-ascii 64),
        issuer: principal,
        issue-date: uint,
        expiry-date: (optional uint),
        is-verified: bool,
        is-public: bool
    }
)

;; Track claims per identity
(define-map identity-claims
    { identity-id: uint, claim-type: (string-ascii 50) }
    { claim-id: uint }
)

;; Trusted Issuers Registry
(define-map trusted-issuers
    { issuer: principal }
    {
        name: (string-ascii 100),
        issuer-type: (string-ascii 50),
        registration-date: uint,
        is-active: bool,
        reputation-score: uint,
        credentials-issued: uint
    }
)

;; Verification Requests
(define-map verification-requests
    { verification-id: uint }
    {
        identity-id: uint,
        verifier: principal,
        request-date: uint,
        verification-type: (string-ascii 50),
        status: (string-ascii 50),
        completion-date: (optional uint),
        result: (optional bool)
    }
)

;; Access Control - Who can access what data
(define-map data-access-grants
    { identity-id: uint, accessor: principal, data-type: (string-ascii 50) }
    {
        granted-at: uint,
        expires-at: uint,
        is-active: bool,
        purpose: (string-ascii 200)
    }
)

;; Identity Attestations - Third-party confirmations
(define-map attestations
    { identity-id: uint, attestor: principal, attestation-type: (string-ascii 50) }
    {
        attestation-date: uint,
        attestation-hash: (string-ascii 64),
        confidence-level: uint,
        is-valid: bool
    }
)

;; Identity Relationships - Connections between identities
(define-map relationships
    { identity-id-1: uint, identity-id-2: uint }
    {
        relationship-type: (string-ascii 50),
        established-date: uint,
        verified: bool,
        is-active: bool
    }
)

;; Reputation Scores
(define-map reputation
    { identity-id: uint }
    {
        trust-score: uint,
        verification-count: uint,
        credential-count: uint,
        attestation-count: uint,
        last-updated: uint
    }
)

;; Activity Log - Track identity usage
(define-map activity-log
    { identity-id: uint, activity-id: uint }
    {
        activity-type: (string-ascii 50),
        timestamp: uint,
        actor: principal,
        details-hash: (string-ascii 64)
    }
)

;; Track activity count per identity
(define-map activity-count
    { identity-id: uint }
    { count: uint }
)

;; Backup Keys - For identity recovery
(define-map backup-keys
    { identity-id: uint, key-index: uint }
    {
        key-hash: (string-ascii 64),
        added-date: uint,
        is-active: bool
    }
)

;; Track backup key count per identity
(define-map backup-key-count
    { identity-id: uint }
    { count: uint }
)

;; Read-only functions

(define-read-only (get-identity (identity-id uint))
    (map-get? identities { identity-id: identity-id })
)

(define-read-only (get-identity-by-principal (owner principal))
    (match (map-get? principal-to-identity { owner: owner })
        mapping (get-identity (get identity-id mapping))
        none
    )
)

(define-read-only (get-personal-info (identity-id uint))
    (map-get? personal-info { identity-id: identity-id })
)

(define-read-only (get-credential (credential-id uint))
    (map-get? credentials { credential-id: credential-id })
)

(define-read-only (get-claim (claim-id uint))
    (map-get? claims { claim-id: claim-id })
)

(define-read-only (get-identity-claim (identity-id uint) (claim-type (string-ascii 50)))
    (match (map-get? identity-claims { identity-id: identity-id, claim-type: claim-type })
        mapping (get-claim (get claim-id mapping))
        none
    )
)

(define-read-only (get-trusted-issuer (issuer principal))
    (map-get? trusted-issuers { issuer: issuer })
)

(define-read-only (get-verification-request (verification-id uint))
    (map-get? verification-requests { verification-id: verification-id })
)

(define-read-only (has-access-grant (identity-id uint) (accessor principal) (data-type (string-ascii 50)))
    (match (map-get? data-access-grants 
        { identity-id: identity-id, accessor: accessor, data-type: data-type })
        grant (get is-active grant)
        false
    )
)

(define-read-only (get-attestation (identity-id uint) (attestor principal) (attestation-type (string-ascii 50)))
    (map-get? attestations 
        { identity-id: identity-id, attestor: attestor, attestation-type: attestation-type })
)

(define-read-only (get-reputation (identity-id uint))
    (default-to 
        { trust-score: u0, verification-count: u0, credential-count: u0, 
          attestation-count: u0, last-updated: u0 }
        (map-get? reputation { identity-id: identity-id }))
)

(define-read-only (is-identity-active (identity-id uint))
    (match (get-identity identity-id)
        identity-data
            (ok (is-eq (get status identity-data) u1))
        err-not-found
    )
)

(define-read-only (is-credential-valid (credential-id uint) (current-time uint))
    (match (get-credential credential-id)
        cred-data
            (ok (and
                (not (get is-revoked cred-data))
                (<= current-time (get expiry-date cred-data))))
        err-not-found
    )
)

(define-read-only (get-credential-count (identity-id uint))
    (default-to { count: u0 }
        (map-get? credential-count { identity-id: identity-id }))
)

(define-read-only (get-activity-count (identity-id uint))
    (default-to { count: u0 }
        (map-get? activity-count { identity-id: identity-id }))
)

;; Private functions

(define-private (is-identity-owner (identity-id uint) (user principal))
    (match (get-identity identity-id)
        identity-data (is-eq (get owner identity-data) user)
        false
    )
)

(define-private (is-trusted-issuer (issuer principal))
    (match (get-trusted-issuer issuer)
        issuer-data (get is-active issuer-data)
        false
    )
)

(define-private (log-activity (identity-id uint) (activity-type (string-ascii 50)) (timestamp uint) (details-hash (string-ascii 64)))
    (let
        (
            (current-count (get count (default-to { count: u0 }
                (map-get? activity-count { identity-id: identity-id }))))
            (new-activity-id (+ current-count u1))
        )
        (map-set activity-log
            { identity-id: identity-id, activity-id: new-activity-id }
            {
                activity-type: activity-type,
                timestamp: timestamp,
                actor: tx-sender,
                details-hash: details-hash
            }
        )
        
        (map-set activity-count
            { identity-id: identity-id }
            { count: new-activity-id }
        )
        
        (ok new-activity-id)
    )
)

;; Public functions

;; Register a trusted issuer (admin only)
(define-public (register-issuer
    (issuer principal)
    (name (string-ascii 100))
    (issuer-type (string-ascii 50))
    (registration-date uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set trusted-issuers
            { issuer: issuer }
            {
                name: name,
                issuer-type: issuer-type,
                registration-date: registration-date,
                is-active: true,
                reputation-score: u100,
                credentials-issued: u0
            }
        )
        
        (ok true)
    )
)

;; Create a new digital identity
(define-public (create-identity
    (did (string-ascii 100))
    (created-at uint)
    (metadata-hash (string-ascii 64))
    (recovery-address (optional principal)))
    (let
        (
            (new-identity-id (+ (var-get identity-counter) u1))
        )
        ;; Check if user already has an identity
        (asserts! (is-none (map-get? principal-to-identity { owner: tx-sender })) 
            err-already-exists)
        
        (map-set identities
            { identity-id: new-identity-id }
            {
                owner: tx-sender,
                did: did,
                created-at: created-at,
                updated-at: created-at,
                status: u4,
                verification-level: u0,
                metadata-hash: metadata-hash,
                recovery-address: recovery-address,
                is-verified: false
            }
        )
        
        ;; Map principal to identity
        (map-set principal-to-identity
            { owner: tx-sender }
            { identity-id: new-identity-id }
        )
        
        ;; Initialize counters
        (map-set credential-count
            { identity-id: new-identity-id }
            { count: u0 }
        )
        
        (map-set activity-count
            { identity-id: new-identity-id }
            { count: u0 }
        )
        
        (map-set backup-key-count
            { identity-id: new-identity-id }
            { count: u0 }
        )
        
        ;; Initialize reputation
        (map-set reputation
            { identity-id: new-identity-id }
            {
                trust-score: u50,
                verification-count: u0,
                credential-count: u0,
                attestation-count: u0,
                last-updated: created-at
            }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity new-identity-id "identity-created" created-at metadata-hash))
        
        (var-set identity-counter new-identity-id)
        (ok new-identity-id)
    )
)

;; Add personal information
(define-public (add-personal-info
    (identity-id uint)
    (full-name-hash (string-ascii 64))
    (date-of-birth-hash (string-ascii 64))
    (email-hash (string-ascii 64))
    (phone-hash (string-ascii 64))
    (address-hash (string-ascii 64))
    (nationality (string-ascii 50))
    (biometric-hash (optional (string-ascii 64))))
    (begin
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        
        (map-set personal-info
            { identity-id: identity-id }
            {
                full-name-hash: full-name-hash,
                date-of-birth-hash: date-of-birth-hash,
                email-hash: email-hash,
                phone-hash: phone-hash,
                address-hash: address-hash,
                nationality: nationality,
                biometric-hash: biometric-hash
            }
        )
        
        (ok true)
    )
)

;; Issue a verifiable credential
(define-public (issue-credential
    (identity-id uint)
    (credential-type uint)
    (subject principal)
    (issue-date uint)
    (expiry-date uint)
    (credential-hash (string-ascii 64))
    (verification-method (string-ascii 100)))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
            (new-credential-id (+ (var-get credential-counter) u1))
            (current-count (get count (get-credential-count identity-id)))
            (issuer-data (unwrap! (get-trusted-issuer tx-sender) err-invalid-issuer))
        )
        (asserts! (is-trusted-issuer tx-sender) err-invalid-issuer)
        (asserts! (> expiry-date issue-date) err-invalid-data)
        
        (map-set credentials
            { credential-id: new-credential-id }
            {
                identity-id: identity-id,
                credential-type: credential-type,
                issuer: tx-sender,
                subject: subject,
                issue-date: issue-date,
                expiry-date: expiry-date,
                credential-hash: credential-hash,
                is-revoked: false,
                revocation-date: none,
                verification-method: verification-method
            }
        )
        
        ;; Link credential to identity
        (map-set identity-credentials
            { identity-id: identity-id, credential-id: new-credential-id }
            {
                credential-type: credential-type,
                is-active: true
            }
        )
        
        ;; Update credential count
        (map-set credential-count
            { identity-id: identity-id }
            { count: (+ current-count u1) }
        )
        
        ;; Update issuer stats
        (map-set trusted-issuers
            { issuer: tx-sender }
            (merge issuer-data {
                credentials-issued: (+ (get credentials-issued issuer-data) u1)
            })
        )
        
        ;; Update reputation
        (let
            (
                (rep-data (get-reputation identity-id))
            )
            (map-set reputation
                { identity-id: identity-id }
                (merge rep-data {
                    credential-count: (+ (get credential-count rep-data) u1),
                    trust-score: (if (< (get trust-score rep-data) u100)
                        (+ (get trust-score rep-data) u5)
                        u100),
                    last-updated: issue-date
                })
            )
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "credential-issued" issue-date credential-hash))
        
        (var-set credential-counter new-credential-id)
        (ok new-credential-id)
    )
)

;; Revoke a credential
(define-public (revoke-credential (credential-id uint) (revocation-date uint))
    (let
        (
            (cred-data (unwrap! (get-credential credential-id) err-not-found))
        )
        (asserts! (is-eq tx-sender (get issuer cred-data)) err-unauthorized)
        (asserts! (not (get is-revoked cred-data)) err-credential-revoked)
        
        (map-set credentials
            { credential-id: credential-id }
            (merge cred-data {
                is-revoked: true,
                revocation-date: (some revocation-date)
            })
        )
        
        ;; Update linked credential status
        (map-set identity-credentials
            { identity-id: (get identity-id cred-data), credential-id: credential-id }
            {
                credential-type: (get credential-type cred-data),
                is-active: false
            }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity (get identity-id cred-data) 
            "credential-revoked" revocation-date (get credential-hash cred-data)))
        
        (ok true)
    )
)

;; Add a claim to identity
(define-public (add-claim
    (identity-id uint)
    (claim-type (string-ascii 50))
    (claim-value-hash (string-ascii 64))
    (issue-date uint)
    (expiry-date (optional uint))
    (is-public bool))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
            (new-claim-id (+ (var-get claim-counter) u1))
        )
        (asserts! (or
            (is-identity-owner identity-id tx-sender)
            (is-trusted-issuer tx-sender)) err-unauthorized)
        
        ;; Check if claim already exists
        (asserts! (is-none (map-get? identity-claims 
            { identity-id: identity-id, claim-type: claim-type })) err-claim-exists)
        
        (map-set claims
            { claim-id: new-claim-id }
            {
                identity-id: identity-id,
                claim-type: claim-type,
                claim-value-hash: claim-value-hash,
                issuer: tx-sender,
                issue-date: issue-date,
                expiry-date: expiry-date,
                is-verified: (is-trusted-issuer tx-sender),
                is-public: is-public
            }
        )
        
        ;; Map claim to identity
        (map-set identity-claims
            { identity-id: identity-id, claim-type: claim-type }
            { claim-id: new-claim-id }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "claim-added" issue-date claim-value-hash))
        
        (var-set claim-counter new-claim-id)
        (ok new-claim-id)
    )
)

;; Grant data access to another party
(define-public (grant-data-access
    (identity-id uint)
    (accessor principal)
    (data-type (string-ascii 50))
    (granted-at uint)
    (expires-at uint)
    (purpose (string-ascii 200)))
    (begin
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        (asserts! (> expires-at granted-at) err-invalid-data)
        
        (map-set data-access-grants
            { identity-id: identity-id, accessor: accessor, data-type: data-type }
            {
                granted-at: granted-at,
                expires-at: expires-at,
                is-active: true,
                purpose: purpose
            }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "access-granted" granted-at 
            (unwrap-panic (as-max-len? (concat (concat "access-" data-type) "-granted") u64))))
        
        (ok true)
    )
)

;; Revoke data access
(define-public (revoke-data-access
    (identity-id uint)
    (accessor principal)
    (data-type (string-ascii 50))
    (revocation-time uint))
    (let
        (
            (grant-data (unwrap! (map-get? data-access-grants 
                { identity-id: identity-id, accessor: accessor, data-type: data-type })
                err-not-found))
        )
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        
        (map-set data-access-grants
            { identity-id: identity-id, accessor: accessor, data-type: data-type }
            (merge grant-data { is-active: false })
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "access-revoked" revocation-time
            (unwrap-panic (as-max-len? (concat (concat "revoke-" data-type) "-access") u64))))
        
        (ok true)
    )
)

;; Add attestation (third-party verification)
(define-public (add-attestation
    (identity-id uint)
    (attestation-type (string-ascii 50))
    (attestation-date uint)
    (attestation-hash (string-ascii 64))
    (confidence-level uint))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
        )
        (asserts! (is-trusted-issuer tx-sender) err-invalid-issuer)
        (asserts! (<= confidence-level u100) err-invalid-data)
        
        (map-set attestations
            { identity-id: identity-id, attestor: tx-sender, attestation-type: attestation-type }
            {
                attestation-date: attestation-date,
                attestation-hash: attestation-hash,
                confidence-level: confidence-level,
                is-valid: true
            }
        )
        
        ;; Update reputation
        (let
            (
                (rep-data (get-reputation identity-id))
            )
            (map-set reputation
                { identity-id: identity-id }
                (merge rep-data {
                    attestation-count: (+ (get attestation-count rep-data) u1),
                    trust-score: (if (< (get trust-score rep-data) u100)
                        (+ (get trust-score rep-data) u3)
                        u100),
                    last-updated: attestation-date
                })
            )
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "attestation-added" attestation-date attestation-hash))
        
        (ok true)
    )
)

;; Request verification
(define-public (request-verification
    (identity-id uint)
    (verifier principal)
    (request-date uint)
    (verification-type (string-ascii 50)))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
            (new-verification-id (+ (var-get verification-counter) u1))
        )
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        
        (map-set verification-requests
            { verification-id: new-verification-id }
            {
                identity-id: identity-id,
                verifier: verifier,
                request-date: request-date,
                verification-type: verification-type,
                status: "pending",
                completion-date: none,
                result: none
            }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "verification-requested" request-date
            (unwrap-panic (as-max-len? verification-type u64))))
        
        (var-set verification-counter new-verification-id)
        (ok new-verification-id)
    )
)

;; Complete verification
(define-public (complete-verification
    (verification-id uint)
    (completion-date uint)
    (result bool))
    (let
        (
            (verification-data (unwrap! (get-verification-request verification-id) err-not-found))
            (identity-id (get identity-id verification-data))
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
        )
        (asserts! (is-eq tx-sender (get verifier verification-data)) err-unauthorized)
        
        (map-set verification-requests
            { verification-id: verification-id }
            (merge verification-data {
                status: "completed",
                completion-date: (some completion-date),
                result: (some result)
            })
        )
        
        ;; Update identity if verification passed
        (if result
            (begin
                (map-set identities
                    { identity-id: identity-id }
                    (merge identity-data {
                        is-verified: true,
                        status: u1,
                        verification-level: (+ (get verification-level identity-data) u1),
                        updated-at: completion-date
                    })
                )
                
                ;; Update reputation
                (let
                    (
                        (rep-data (get-reputation identity-id))
                    )
                    (map-set reputation
                        { identity-id: identity-id }
                        (merge rep-data {
                            verification-count: (+ (get verification-count rep-data) u1),
                            trust-score: (if (< (get trust-score rep-data) u100)
                                (+ (get trust-score rep-data) u10)
                                u100),
                            last-updated: completion-date
                        })
                    )
                )
            )
            true
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "verification-completed" completion-date
            (if result 
                "verification-passed" 
                "verification-failed")))
        
        (ok true)
    )
)

;; Establish relationship between identities
(define-public (establish-relationship
    (other-identity-id uint)
    (relationship-type (string-ascii 50))
    (established-date uint))
    (let
        (
            (my-identity-mapping (unwrap! (map-get? principal-to-identity { owner: tx-sender })
                err-not-found))
            (my-identity-id (get identity-id my-identity-mapping))
            (other-identity-data (unwrap! (get-identity other-identity-id) err-not-found))
        )
        (map-set relationships
            { identity-id-1: my-identity-id, identity-id-2: other-identity-id }
            {
                relationship-type: relationship-type,
                established-date: established-date,
                verified: false,
                is-active: true
            }
        )
        
        ;; Log activity for both identities
        (unwrap-panic (log-activity my-identity-id "relationship-established" 
            established-date (unwrap-panic (as-max-len? relationship-type u64))))
        
        (ok true)
    )
)

;; Add backup key for recovery
(define-public (add-backup-key
    (identity-id uint)
    (key-hash (string-ascii 64))
    (added-date uint))
    (let
        (
            (current-count (get count (default-to { count: u0 }
                (map-get? backup-key-count { identity-id: identity-id }))))
            (new-key-index (+ current-count u1))
        )
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        
        (map-set backup-keys
            { identity-id: identity-id, key-index: new-key-index }
            {
                key-hash: key-hash,
                added-date: added-date,
                is-active: true
            }
        )
        
        (map-set backup-key-count
            { identity-id: identity-id }
            { count: new-key-index }
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "backup-key-added" added-date key-hash))
        
        (ok new-key-index)
    )
)

;; Update identity status
(define-public (update-identity-status (identity-id uint) (new-status uint) (update-time uint))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
        )
        (asserts! (or
            (is-identity-owner identity-id tx-sender)
            (is-eq tx-sender contract-owner)) err-unauthorized)
        (asserts! (<= new-status u4) err-invalid-data)
        
        (map-set identities
            { identity-id: identity-id }
            (merge identity-data {
                status: new-status,
                updated-at: update-time
            })
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "status-updated" update-time
            (if (is-eq new-status u1) "active"
                (if (is-eq new-status u2) "suspended"
                    (if (is-eq new-status u3) "revoked" "pending")))))
        
        (ok true)
    )
)

;; Update identity metadata
(define-public (update-metadata (identity-id uint) (new-metadata-hash (string-ascii 64)) (update-time uint))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
        )
        (asserts! (is-identity-owner identity-id tx-sender) err-unauthorized)
        
        (map-set identities
            { identity-id: identity-id }
            (merge identity-data {
                metadata-hash: new-metadata-hash,
                updated-at: update-time
            })
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "metadata-updated" update-time new-metadata-hash))
        
        (ok true)
    )
)

;; Recover identity using backup key
(define-public (recover-identity
    (identity-id uint)
    (key-index uint)
    (key-hash (string-ascii 64))
    (new-owner principal)
    (recovery-time uint))
    (let
        (
            (identity-data (unwrap! (get-identity identity-id) err-not-found))
            (backup-key-data (unwrap! (map-get? backup-keys 
                { identity-id: identity-id, key-index: key-index }) err-not-found))
            (recovery-addr (unwrap! (get recovery-address identity-data) err-unauthorized))
        )
        (asserts! (is-eq tx-sender recovery-addr) err-unauthorized)
        (asserts! (is-eq (get key-hash backup-key-data) key-hash) err-unauthorized)
        (asserts! (get is-active backup-key-data) err-unauthorized)
        
        ;; Transfer ownership
        (map-set identities
            { identity-id: identity-id }
            (merge identity-data {
                owner: new-owner,
                updated-at: recovery-time
            })
        )
        
        ;; Update principal mapping
        (map-delete principal-to-identity { owner: (get owner identity-data) })
        (map-set principal-to-identity
            { owner: new-owner }
            { identity-id: identity-id }
        )
        
        ;; Deactivate used backup key
        (map-set backup-keys
            { identity-id: identity-id, key-index: key-index }
            (merge backup-key-data { is-active: false })
        )
        
        ;; Log activity
        (unwrap-panic (log-activity identity-id "identity-recovered" recovery-time key-hash))
        
        (ok true)
    )
)

;; Deactivate issuer (admin only)
(define-public (deactivate-issuer (issuer principal))
    (let
        (
            (issuer-data (unwrap! (get-trusted-issuer issuer) err-not-found))
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set trusted-issuers
            { issuer: issuer }
            (merge issuer-data { is-active: false })
        )
        
        (ok true)
    )
)

;; Update issuer reputation (admin only)
(define-public (update-issuer-reputation (issuer principal) (new-score uint))
    (let
        (
            (issuer-data (unwrap! (get-trusted-issuer issuer) err-not-found))
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (<= new-score u100) err-invalid-data)
        
        (map-set trusted-issuers
            { issuer: issuer }
            (merge issuer-data { reputation-score: new-score })
        )
        
        (ok true)
    )
)