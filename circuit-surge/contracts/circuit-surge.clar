;; CircuitSurge - Zero-Knowledge Social Identity Protocol
;; A privacy-preserving reputation verification system

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-insufficient-balance (err u103))
(define-constant err-invalid-proof (err u104))
(define-constant err-unauthorized (err u105))

;; Data Variables
(define-data-var total-surge-tokens uint u0)
(define-data-var reputation-threshold uint u1000)
(define-data-var proof-validity-period uint u144) ;; ~24 hours in blocks

;; Data Maps
(define-map user-reputations 
    principal 
    {
        score: uint,
        last-updated: uint,
        proof-count: uint,
        stake-amount: uint
    }
)

(define-map surge-token-balances principal uint)

(define-map reputation-proofs 
    {user: principal, proof-id: uint}
    {
        merkle-root: (buff 32),
        timestamp: uint,
        verified: bool,
        reputation-delta: int
    }
)

(define-map user-proof-counts principal uint)

(define-map staked-tokens 
    principal 
    {
        amount: uint,
        locked-until: uint
    }
)

(define-map delegated-reputation
    {delegator: principal, delegatee: principal}
    {
        amount: uint,
        expires-at: uint
    }
)

;; Authorization map for dispute resolution
(define-map dispute-resolvers principal bool)

;; Read-only functions

(define-read-only (get-reputation (user principal))
    (default-to 
        {score: u0, last-updated: u0, proof-count: u0, stake-amount: u0}
        (map-get? user-reputations user)
    )
)

(define-read-only (get-surge-balance (user principal))
    (default-to u0 (map-get? surge-token-balances user))
)

(define-read-only (get-total-supply)
    (var-get total-surge-tokens)
)

(define-read-only (get-proof-details (user principal) (proof-id uint))
    (map-get? reputation-proofs {user: user, proof-id: proof-id})
)

(define-read-only (get-staked-amount (user principal))
    (match (map-get? staked-tokens user)
        stake-info (get amount stake-info)
        u0
    )
)

(define-read-only (is-dispute-resolver (user principal))
    (default-to false (map-get? dispute-resolvers user))
)

;; Private functions

(define-private (mint-surge-tokens (recipient principal) (amount uint))
    (begin
        (var-set total-surge-tokens (+ (var-get total-surge-tokens) amount))
        (map-set surge-token-balances recipient 
            (+ (get-surge-balance recipient) amount))
        (ok amount)
    )
)

(define-private (burn-surge-tokens (user principal) (amount uint))
    (let ((current-balance (get-surge-balance user)))
        (if (>= current-balance amount)
            (begin
                (var-set total-surge-tokens (- (var-get total-surge-tokens) amount))
                (map-set surge-token-balances user (- current-balance amount))
                (ok amount)
            )
            err-insufficient-balance
        )
    )
)

(define-private (update-reputation-score (user principal) (delta int))
    (let ((current-rep (get-reputation user)))
        (let ((new-score (if (> delta 0)
                            (+ (get score current-rep) (to-uint delta))
                            (if (>= (get score current-rep) (to-uint (* delta -1)))
                                (- (get score current-rep) (to-uint (* delta -1)))
                                u0))))
            (begin
                (map-set user-reputations user
                    (merge current-rep {
                        score: new-score,
                        last-updated: block-height,
                        proof-count: (+ (get proof-count current-rep) u1)
                    }))
                new-score
            )
        )
    )
)

;; Public functions

(define-public (initialize-user)
    (let ((existing-rep (map-get? user-reputations tx-sender)))
        (if (is-none existing-rep)
            (begin
                (map-set user-reputations tx-sender {
                    score: u0,
                    last-updated: block-height,
                    proof-count: u0,
                    stake-amount: u0
                })
                (mint-surge-tokens tx-sender u100) ;; Initial token allocation
            )
            err-already-exists
        )
    )
)

(define-public (submit-reputation-proof (proof-id uint) (merkle-root (buff 32)) (reputation-delta int))
    (let ((user-proof-count (default-to u0 (map-get? user-proof-counts tx-sender))))
        (begin
            ;; Store the proof
            (map-set reputation-proofs 
                {user: tx-sender, proof-id: proof-id}
                {
                    merkle-root: merkle-root,
                    timestamp: block-height,
                    verified: false,
                    reputation-delta: reputation-delta
                }
            )
            
            ;; Update proof count
            (map-set user-proof-counts tx-sender (+ user-proof-count u1))
            
            (ok proof-id)
        )
    )
)

(define-public (verify-proof (user principal) (proof-id uint))
    (let ((proof-data (unwrap! (map-get? reputation-proofs {user: user, proof-id: proof-id}) err-not-found)))
        (if (and 
                (not (get verified proof-data))
                (<= (- block-height (get timestamp proof-data)) (var-get proof-validity-period)))
            (begin
                ;; Mark proof as verified
                (map-set reputation-proofs 
                    {user: user, proof-id: proof-id}
                    (merge proof-data {verified: true})
                )
                
                ;; Update reputation score
                (let ((new-score (update-reputation-score user (get reputation-delta proof-data))))
                    (ok new-score)
                )
            )
            err-invalid-proof
        )
    )
)

(define-public (stake-tokens (amount uint))
    (let ((current-balance (get-surge-balance tx-sender)))
        (if (>= current-balance amount)
            (begin
                (try! (burn-surge-tokens tx-sender amount))
                ;; Add to staked amount
                (let ((current-stake (get-staked-amount tx-sender)))
                    (map-set staked-tokens tx-sender {
                        amount: (+ current-stake amount),
                        locked-until: (+ block-height u1008) ;; ~1 week lock
                    })
                )
                
                ;; Update reputation stake amount
                (let ((current-rep (get-reputation tx-sender)))
                    (map-set user-reputations tx-sender
                        (merge current-rep {
                            stake-amount: (+ (get stake-amount current-rep) amount)
                        })
                    )
                )
                
                (ok amount)
            )
            err-insufficient-balance
        )
    )
)

(define-public (unstake-tokens (amount uint))
    (let ((stake-info (unwrap! (map-get? staked-tokens tx-sender) err-not-found)))
        (if (and 
                (>= (get amount stake-info) amount)
                (>= block-height (get locked-until stake-info)))
            (begin
                ;; Update staked amount
                (map-set staked-tokens tx-sender {
                    amount: (- (get amount stake-info) amount),
                    locked-until: (get locked-until stake-info)
                })
                
                ;; Update reputation stake amount
                (let ((current-rep (get-reputation tx-sender)))
                    (map-set user-reputations tx-sender
                        (merge current-rep {
                            stake-amount: (- (get stake-amount current-rep) amount)
                        })
                    )
                )
                
                ;; Add tokens back to balance
                (map-set surge-token-balances tx-sender 
                    (+ (get-surge-balance tx-sender) amount))
                
                (ok amount)
            )
            err-unauthorized
        )
    )
)

(define-public (delegate-reputation (delegatee principal) (amount uint) (duration uint))
    (let ((current-rep (get-reputation tx-sender)))
        (if (>= (get score current-rep) amount)
            (begin
                (map-set delegated-reputation
                    {delegator: tx-sender, delegatee: delegatee}
                    {
                        amount: amount,
                        expires-at: (+ block-height duration)
                    }
                )
                (ok amount)
            )
            err-insufficient-balance
        )
    )
)

(define-public (transfer-surge-tokens (recipient principal) (amount uint))
    (let ((sender-balance (get-surge-balance tx-sender)))
        (if (>= sender-balance amount)
            (begin
                (map-set surge-token-balances tx-sender (- sender-balance amount))
                (map-set surge-token-balances recipient 
                    (+ (get-surge-balance recipient) amount))
                (ok amount)
            )
            err-insufficient-balance
        )
    )
)

;; Admin functions

(define-public (add-dispute-resolver (resolver principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (map-set dispute-resolvers resolver true)
        (ok true)
    )
)

(define-public (resolve-dispute (user principal) (proof-id uint) (is-valid bool))
    (begin
        (asserts! (is-dispute-resolver tx-sender) err-unauthorized)
        (let ((proof-data (unwrap! (map-get? reputation-proofs {user: user, proof-id: proof-id}) err-not-found)))
            (if is-valid
                (begin
                    (try! (verify-proof user proof-id))
                    (ok true)
                )
                (begin
                    ;; Penalize false proof submission
                    (update-reputation-score user -50)
                    (ok false)
                )
            )
        )
    )
)

(define-public (set-reputation-threshold (new-threshold uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set reputation-threshold new-threshold)
        (ok new-threshold)
    )
)