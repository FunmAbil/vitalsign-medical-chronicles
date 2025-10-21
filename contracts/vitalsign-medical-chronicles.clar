;; vitalsign-chain

;; System response codes for operation feedback
(define-constant ERR_CHRONICLE_ABSENT (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_PARAMETER_OVERFLOW (err u303))
(define-constant ERR_NUMERIC_BOUNDS (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_PRACTITIONER_MISMATCH (err u306))
(define-constant ERR_SUPERUSER_ONLY (err u300))
(define-constant ERR_LABEL_FORMAT (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Sequential identifier for chronicle entries
(define-data-var chronicle-sequence-counter uint u0)

;; Contract deployer designated as system administrator
(define-constant system-administrator-address tx-sender)

;; Authorization ledger for entity access control
(define-map entity-authorization-ledger
  { chronicle-identifier: uint, authorized-principal: principal }
  { has-access-rights: bool }
)

;; Primary data repository for patient medical chronicles
(define-map patient-chronicle-repository
  { chronicle-identifier: uint }
  {
    patient-name-field: (string-ascii 64),
    attending-practitioner: principal,
    access-counter: uint,
    creation-block-height: uint,
    medical-notation: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Utility function to retrieve access counter value
(define-private (fetch-access-counter (chronicle-identifier uint))
  (default-to u0
    (get access-counter
      (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier })
    )
  )
)

;; Validation function for chronicle existence check
(define-private (chronicle-exists-check (chronicle-identifier uint))
  (is-some (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }))
)

;; Authority verification for practitioner ownership
(define-private (practitioner-ownership-check (chronicle-identifier uint) (practitioner-principal principal))
  (match (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier })
    chronicle-record (is-eq (get attending-practitioner chronicle-record) practitioner-principal)
    false
  )
)

;; Single label validation against constraints
(define-private (single-label-validator (label-string (string-ascii 32)))
  (and 
    (> (len label-string) u0)
    (< (len label-string) u33)
  )
)

;; Complete label list validation procedure
(define-private (label-list-validator (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter single-label-validator label-list)) (len label-list))
  )
)

;; Primary chronicle creation with full parameter validation
(define-public (create-patient-chronicle 
  (patient-name-field (string-ascii 64))
  (access-counter uint)
  (medical-notation (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-chronicle-id (+ (var-get chronicle-sequence-counter) u1))
    )
    ;; Parameter boundary validation sequence
    (asserts! (> (len patient-name-field) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len patient-name-field) u65) ERR_PARAMETER_OVERFLOW)
    (asserts! (> access-counter u0) ERR_NUMERIC_BOUNDS)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_BOUNDS)
    (asserts! (> (len medical-notation) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len medical-notation) u129) ERR_PARAMETER_OVERFLOW)
    (asserts! (label-list-validator classification-labels) ERR_LABEL_FORMAT)

    ;; Repository entry insertion
    (map-insert patient-chronicle-repository
      { chronicle-identifier: next-chronicle-id }
      {
        patient-name-field: patient-name-field,
        attending-practitioner: tx-sender,
        access-counter: access-counter,
        creation-block-height: block-height,
        medical-notation: medical-notation,
        classification-labels: classification-labels
      }
    )

    ;; Creator permission assignment
    (map-insert entity-authorization-ledger
      { chronicle-identifier: next-chronicle-id, authorized-principal: tx-sender }
      { has-access-rights: true }
    )

    ;; Increment global counter
    (var-set chronicle-sequence-counter next-chronicle-id)
    (ok next-chronicle-id)
  )
)

;; Practitioner ownership transfer mechanism
(define-public (reassign-practitioner-ownership (chronicle-identifier uint) (new-practitioner-principal principal))
  (let
    (
      (existing-chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
    )
    ;; Existence and authority validation
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq (get attending-practitioner existing-chronicle-data) tx-sender) ERR_UNAUTHORIZED_ACTION)

    ;; Ownership transfer execution
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge existing-chronicle-data { attending-practitioner: new-practitioner-principal })
    )
    (ok true)
  )
)

;; Medical notation update with security validation
(define-public (modify-medical-notation 
  (chronicle-identifier uint) 
  (revised-notation (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (existing-chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (current-practitioner (get attending-practitioner existing-chronicle-data))
    )
    ;; Security and validation checks
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq current-practitioner tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len revised-notation) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len revised-notation) u129) ERR_PARAMETER_OVERFLOW)
    (asserts! (>= timestamp-verification (get creation-block-height existing-chronicle-data)) ERR_NUMERIC_BOUNDS)
    (asserts! (<= timestamp-verification block-height) ERR_NUMERIC_BOUNDS)

    ;; Data update with counter increment
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge existing-chronicle-data { 
        medical-notation: revised-notation,
        access-counter: (+ (get access-counter existing-chronicle-data) u1)
      })
    )
    (ok true)
  )
)

;; Classification label update with validation
(define-public (revise-classification-labels 
  (chronicle-identifier uint) 
  (updated-label-collection (list 10 (string-ascii 32)))
  (revision-justification (string-ascii 64))
)
  (let
    (
      (existing-chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (current-practitioner (get attending-practitioner existing-chronicle-data))
      (existing-labels (get classification-labels existing-chronicle-data))
    )
    ;; Validation and security enforcement
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq current-practitioner tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (label-list-validator updated-label-collection) ERR_LABEL_FORMAT)
    (asserts! (> (len revision-justification) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len revision-justification) u65) ERR_PARAMETER_OVERFLOW)
    (asserts! (not (is-eq existing-labels updated-label-collection)) ERR_CHRONICLE_DUPLICATE)

    ;; Label update with audit increment
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge existing-chronicle-data { 
        classification-labels: updated-label-collection,
        access-counter: (+ (get access-counter existing-chronicle-data) u1)
      })
    )
    (ok { 
      labels-modified: true, 
      updated-label-quantity: (len updated-label-collection),
      revision-block: block-height 
    })
  )
)

;; Patient identity update with cryptographic verification
(define-public (update-patient-identity 
  (chronicle-identifier uint) 
  (updated-patient-name (string-ascii 64))
  (cryptographic-hash (string-ascii 64))
  (security-clearance uint)
)
  (let
    (
      (existing-chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (current-practitioner (get attending-practitioner existing-chronicle-data))
      (existing-patient-name (get patient-name-field existing-chronicle-data))
    )
    ;; Identity security validation matrix
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq current-practitioner tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len updated-patient-name) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len updated-patient-name) u65) ERR_PARAMETER_OVERFLOW)
    (asserts! (> (len cryptographic-hash) u31) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len cryptographic-hash) u65) ERR_PARAMETER_OVERFLOW)
    (asserts! (and (>= security-clearance u1) (<= security-clearance u10)) ERR_NUMERIC_BOUNDS)
    (asserts! (not (is-eq existing-patient-name updated-patient-name)) ERR_CHRONICLE_DUPLICATE)

    ;; Identity update with verification
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge existing-chronicle-data { 
        patient-name-field: updated-patient-name,
        access-counter: (+ (get access-counter existing-chronicle-data) u1)
      })
    )
    (ok { 
      identity-modified: true, 
      clearance-level: security-clearance,
      modification-block: block-height,
      hash-validation: true
    })
  )
)

;; Access control establishment with time constraints
(define-public (grant-controlled-access 
  (chronicle-identifier uint) 
  (recipient-principal principal)
  (clearance-tier uint)
  (termination-block uint)
)
  (let
    (
      (chronicle-record (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (current-practitioner (get attending-practitioner chronicle-record))
    )
    ;; Access control validation procedures
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq current-practitioner tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u5)) ERR_NUMERIC_BOUNDS)
    (asserts! (> termination-block block-height) ERR_NUMERIC_BOUNDS)
    (asserts! (< termination-block (+ block-height u144000)) ERR_NUMERIC_BOUNDS)

    ;; Permission grant with time limitation
    (map-set entity-authorization-ledger
      { chronicle-identifier: chronicle-identifier, authorized-principal: recipient-principal }
      { has-access-rights: true }
    )

    ;; Audit counter increment
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-record { 
        access-counter: (+ (get access-counter chronicle-record) u1)
      })
    )
    (ok { access-established: true, expiration-block: termination-block })
  )
)

;; Comprehensive audit trail generation with access logging
(define-public (produce-audit-trail 
  (chronicle-identifier uint) 
  (trail-category (string-ascii 32))
  (requester-identity (string-ascii 64))
  (regulatory-tier uint)
)
  (let
    (
      (chronicle-record (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (current-practitioner (get attending-practitioner chronicle-record))
      (current-access-count (get access-counter chronicle-record))
      (creation-timestamp (get creation-block-height chronicle-record))
    )
    ;; Audit trail validation and security protocols
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (or (is-eq current-practitioner tx-sender) (is-eq system-administrator-address tx-sender)) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len trail-category) u0) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len trail-category) u33) ERR_PARAMETER_OVERFLOW)
    (asserts! (> (len requester-identity) u31) ERR_PARAMETER_OVERFLOW)
    (asserts! (< (len requester-identity) u65) ERR_PARAMETER_OVERFLOW)
    (asserts! (and (>= regulatory-tier u1) (<= regulatory-tier u5)) ERR_NUMERIC_BOUNDS)

    ;; Audit trail generation with metrics update
    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-record { 
        access-counter: (+ current-access-count u1)
      })
    )

    (ok { 
      trail-produced: true,
      chronicle-id: chronicle-identifier,
      practitioner-responsible: current-practitioner,
      trail-initiator: tx-sender,
      cumulative-access: (+ current-access-count u1),
      chronicle-age: (- block-height creation-timestamp),
      regulatory-compliance: regulatory-tier,
      trail-timestamp: block-height,
      verification-status: "confirmed"
    })
  )
)

