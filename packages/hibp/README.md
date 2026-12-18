# Have I Been Pwned

Use only for the organization's own authorized accounts and verified domains under a valid [subscription](https://haveibeenpwned.com/Subscription). Review [terms](https://haveibeenpwned.com/TermsOfUse) and [API limits](https://haveibeenpwned.com/API/v3) before activation. Results must visibly credit [Have I Been Pwned](https://haveibeenpwned.com/). Disable any route or report outside the approved use. Requests may disclose email addresses, domains and breach identifiers.

The local installer must supply CORE_URL, a newly issued CONNECTOR_TOKEN, HIBP_API_KEY and a read-only /run/opendrp/approval.json derived from the trusted catalog and local approvals. Keep keys out of files and logs. A key alone cannot authorize transfer. Expired reviews or revoked approval require a new decision. Stop the container to withdraw access immediately. No other provider or shared volume is required.

Until a trusted installer and approved catalog are available use only isolated fixtures. Run python -m pytest packages/hibp with the SDK installed and pytest-asyncio enabled. Provider errors and missing coverage must be investigated before relying on empty results.
