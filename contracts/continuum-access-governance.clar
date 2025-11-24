;; continuum-access-governance

;; Error constants for operation validation
(define-constant ERROR_ASSET_NOT_FOUND (err u301))
(define-constant ERROR_ASSET_ALREADY_EXISTS (err u302))
(define-constant ERROR_INVALID_IDENTIFIER (err u303))
(define-constant ERROR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERROR_ACCESS_DENIED (err u305))
(define-constant ERROR_LOCATION_INVALID (err u306))
(define-constant ERROR_OPERATION_FORBIDDEN (err u307))
(define-constant ERROR_PERMISSION_DENIED (err u308))
(define-constant ERROR_VERIFICATION_FAILED (err u309))
(define-constant ERROR_ADDRESS_INVALID (err u310))
(define-constant ERROR_TRACKING_EXISTS (err u311))
(define-constant ERROR_TRACKING_NOT_FOUND (err u312))

;; Root authority for contract operations
(define-constant CONTRACT_OWNER tx-sender)

;; Global counter for asset identification
(define-data-var asset-counter uint u0)

;; Core data structure for asset registry entries
(define-map asset-registry
  { asset-id: uint }
  {
    identifier-name: (string-ascii 64),
    owner-address: principal,
    numerical-weight: uint,
    block-registered: uint,
    location-identifier: (string-ascii 32),
    metadata-description: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for asset permissions
(define-map access-control-list
  { asset-id: uint, accessor-address: principal }
  { 
    access-granted: bool,
    granted-by: principal,
    granted-at-height: uint
  }
)

;; Tracking system for user interests
(define-map interest-tracker
  { tracker-address: principal, tracked-asset: uint }
  {
    tracking-started: uint,
    last-interaction: uint
  }
)

;; Read-only function to verify access privileges
(define-read-only (check-access-granted (asset-id uint) (accessor-address principal))
  (ok (is-access-authorized asset-id accessor-address))
)

;; Public function to modify asset data
(define-public (modify-asset-data (asset-id uint) (updated-identifier (string-ascii 64)) (updated-weight uint) 
                                     (updated-location (string-ascii 32)) (updated-metadata (string-ascii 128)) 
                                     (updated-categories (list 10 (string-ascii 32))))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get owner-address existing-asset) tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len updated-identifier) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-identifier) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> updated-weight u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< updated-weight u1000000000) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len updated-location) u0) ERROR_LOCATION_INVALID)
    (asserts! (< (len updated-location) u33) ERROR_LOCATION_INVALID)
    (asserts! (> (len updated-metadata) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-metadata) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (validate-category-list updated-categories) ERROR_INVALID_IDENTIFIER)

    (map-set asset-registry
      { asset-id: asset-id }
      (merge existing-asset { 
        identifier-name: updated-identifier, 
        numerical-weight: updated-weight, 
        location-identifier: updated-location, 
        metadata-description: updated-metadata, 
        category-tags: updated-categories 
      })
    )
    (ok true)
  )
)

;; Public function to change asset ownership
(define-public (change-ownership (asset-id uint) (recipient-address principal))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-owner-of-asset asset-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq recipient-address tx-sender)) ERROR_VERIFICATION_FAILED)
    (asserts! (validate-address-format recipient-address) ERROR_ADDRESS_INVALID)

    (map-set asset-registry
      { asset-id: asset-id }
      (merge existing-asset { owner-address: recipient-address })
    )
    (map-set access-control-list
      { asset-id: asset-id, accessor-address: recipient-address }
      {
        access-granted: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke access privileges
(define-public (revoke-access-rights (asset-id uint) (target-address principal))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
      (existing-permission (unwrap! (map-get? access-control-list { asset-id: asset-id, accessor-address: target-address }) ERROR_ACCESS_DENIED))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-owner-of-asset asset-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERROR_VERIFICATION_FAILED)

    (map-delete access-control-list { asset-id: asset-id, accessor-address: target-address })
    (if (is-currently-tracking asset-id target-address)
      (map-delete interest-tracker { tracker-address: target-address, tracked-asset: asset-id })
      true
    )
    (ok true)
  )
)

;; Public function to verify asset data consistency
(define-public (verify-asset-consistency (asset-id uint))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
      (owner-permission (map-get? access-control-list { asset-id: asset-id, accessor-address: (get owner-address existing-asset) }))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-owner-of-asset asset-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (is-some owner-permission) ERROR_PERMISSION_DENIED)
    (asserts! (and (> (len (get identifier-name existing-asset)) u0) (< (len (get identifier-name existing-asset)) u65)) ERROR_INVALID_IDENTIFIER)
    (asserts! (and (> (get numerical-weight existing-asset) u0) (< (get numerical-weight existing-asset) u1000000000)) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get location-identifier existing-asset)) u0) (< (len (get location-identifier existing-asset)) u33)) ERROR_LOCATION_INVALID)
    (asserts! (and (> (len (get metadata-description existing-asset)) u0) (< (len (get metadata-description existing-asset)) u129)) ERROR_INVALID_IDENTIFIER)
    (asserts! (validate-category-list (get category-tags existing-asset)) ERROR_INVALID_IDENTIFIER)
    (ok true)
  )
)

;; Public function for complex token authentication
(define-public (authenticate-with-token (asset-id uint) (token-input uint) (operation-name (string-ascii 32)))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
      (existing-permission (unwrap! (map-get? access-control-list { asset-id: asset-id, accessor-address: tx-sender }) ERROR_PERMISSION_DENIED))
      (computed-hash (+ asset-id block-height (get numerical-weight existing-asset)))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-access-authorized asset-id tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (> (len operation-name) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-name) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> token-input u0) ERROR_VERIFICATION_FAILED)
    (asserts! (is-eq (mod computed-hash u1000) (mod token-input u1000)) ERROR_VERIFICATION_FAILED)

    (map-set access-control-list
      { asset-id: asset-id, accessor-address: tx-sender }
      (merge existing-permission { granted-at-height: block-height })
    )
    (ok computed-hash)
  )
)

;; Internal helper to validate category tag
(define-private (validate-single-category (category-string (string-ascii 32)))
  (and 
    (> (len category-string) u0)
    (< (len category-string) u33)
  )
)

;; Internal helper to validate category list
(define-private (validate-category-list (category-array (list 10 (string-ascii 32))))
  (and
    (> (len category-array) u0)
    (<= (len category-array) u10)
    (is-eq (len (filter validate-single-category category-array)) (len category-array))
  )
)

;; Internal helper to check tracking status
(define-private (is-currently-tracking (asset-id uint) (tracker-address principal))
  (is-some (map-get? interest-tracker { tracker-address: tracker-address, tracked-asset: asset-id }))
)

;; Internal helper to verify access authorization
(define-private (is-access-authorized (asset-id uint) (accessor-address principal))
  (match (map-get? access-control-list { asset-id: asset-id, accessor-address: accessor-address })
    existing-permission (get access-granted existing-permission)
    false
  )
)

;; Internal helper to validate address format
(define-private (validate-address-format (address-input principal))
  (not (is-eq address-input 'ST000000000000000000002AMW42H))
)

;; Internal helper to verify ownership
(define-private (is-owner-of-asset (asset-id uint) (candidate-address principal))
  (match (map-get? asset-registry { asset-id: asset-id })
    existing-asset (is-eq (get owner-address existing-asset) candidate-address)
    false
  )
)

;; Internal helper to check asset existence
(define-private (is-asset-present (asset-id uint))
  (is-some (map-get? asset-registry { asset-id: asset-id }))
)

;; Public function to grant access privileges
(define-public (grant-access-rights (asset-id uint) (beneficiary-address principal))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-owner-of-asset asset-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq beneficiary-address tx-sender)) ERROR_VERIFICATION_FAILED)

    (map-set access-control-list
      { asset-id: asset-id, accessor-address: beneficiary-address }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to add asset to tracking list
(define-public (add-to-interest-tracker (asset-id uint))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-access-authorized asset-id tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (not (is-currently-tracking asset-id tx-sender)) ERROR_TRACKING_EXISTS)

    (map-insert interest-tracker
      { tracker-address: tx-sender, tracked-asset: asset-id }
      {
        tracking-started: block-height,
        last-interaction: block-height
      }
    )
    (ok true)
  )
)

;; Public function to register new asset entry
(define-public (register-asset-entry (identifier-input (string-ascii 64)) (weight-input uint) (location-input (string-ascii 32)) 
                                    (metadata-input (string-ascii 128)) (categories-input (list 10 (string-ascii 32))))
  (let
    (
      (new-asset-id (+ (var-get asset-counter) u1))
    )
    (asserts! (> (len identifier-input) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len identifier-input) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> weight-input u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< weight-input u1000000000) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len location-input) u0) ERROR_LOCATION_INVALID)
    (asserts! (< (len location-input) u33) ERROR_LOCATION_INVALID)
    (asserts! (> (len metadata-input) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len metadata-input) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (validate-category-list categories-input) ERROR_INVALID_IDENTIFIER)

    (map-insert asset-registry
      { asset-id: new-asset-id }
      {
        identifier-name: identifier-input,
        owner-address: tx-sender,
        numerical-weight: weight-input,
        block-registered: block-height,
        location-identifier: location-input,
        metadata-description: metadata-input,
        category-tags: categories-input
      }
    )
    (map-insert access-control-list
      { asset-id: new-asset-id, accessor-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (var-set asset-counter new-asset-id)
    (ok new-asset-id)
  )
)

;; Public function to generate audit trail
(define-public (generate-audit-record (asset-id uint) (activity-type (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (is-access-authorized asset-id tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (> (len activity-type) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len activity-type) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> (len activity-details) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len activity-details) u97) ERROR_INVALID_IDENTIFIER)

    (map-set access-control-list
      { asset-id: asset-id, accessor-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Public function for admin override and reassignment
(define-public (admin-override-ownership (asset-id uint) (replacement-owner principal) (justification-text (string-ascii 64)))
  (let
    (
      (existing-asset (unwrap! (map-get? asset-registry { asset-id: asset-id }) ERROR_ASSET_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERROR_ACCESS_DENIED)
    (asserts! (is-asset-present asset-id) ERROR_ASSET_NOT_FOUND)
    (asserts! (validate-address-format replacement-owner) ERROR_ADDRESS_INVALID)
    (asserts! (> (len justification-text) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len justification-text) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq replacement-owner (get owner-address existing-asset))) ERROR_VERIFICATION_FAILED)

    (map-set asset-registry
      { asset-id: asset-id }
      (merge existing-asset { owner-address: replacement-owner })
    )
    (map-set access-control-list
      { asset-id: asset-id, accessor-address: replacement-owner }
      {
        access-granted: true,
        granted-by: CONTRACT_OWNER,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)


