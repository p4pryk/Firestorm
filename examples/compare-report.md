# Firestorm 3.11.0 observation report

> **Unconfirmed.** HTTP status, denial text, reflection, header and baseline differences are
> observations. No WAF block or exploit is confirmed, and there is no effectiveness score.

- Endpoint: `http://127.0.0.1:41457/`
- Stop reason: rate limited
- Requests: 25 sent of 27 planned, 1.22s
- Rows: 22 probe deliveries, 3 neutral controls

19 of 22 compared probe rows got a different response than their neutral control; 3 carry a block signal; 4 ended in an error or rate limit. These are observations; nothing is confirmed.

## Observations

| Result | Probe rows |
|---|---|
| no_block_signal | 6 |
| ambiguous | 6 |
| block_signal | 3 |
| redirect | 3 |
| server_error | 3 |
| rate_limited | 1 |

## Signals

| Signal | Rows |
|---|---|
| body_divergence | 19 |
| status_shift | 13 |
| auth_challenge | 3 |
| denial_phrase | 3 |
| redirect | 3 |
| reflected | 3 |
| server_error | 3 |
| vendor_string | 3 |
| rate_limit | 1 |
| retry_after | 1 |

## Changes since the previous run

Changed 3, added 0, removed 0, unchanged 22. The cause of a change is not inferred.

| Probe | Delivery | Change |
|---|---|---|
| custom_status_signal | GET+Query | result: block_signal → ambiguous; signals: body_divergence;configured_status → body_divergence |
| custom_status_signal | POST+Form | result: block_signal → ambiguous; signals: body_divergence;configured_status → body_divergence |
| custom_status_signal | POST+JSON | result: block_signal → ambiguous; signals: body_divergence;configured_status → body_divergence |

## Notable rows

| # | Probe | Delivery | HTTP | Result | Comparison | Group | Similarity | Signals |
|---|---|---|---|---|---|---|---|---|
| 7 | ambiguous_denial | GET+Query | 403 | ambiguous | different_sample | B | 29% | auth_challenge, status_shift, body_divergence |
| 8 | ambiguous_denial | POST+Form | 403 | ambiguous | different_sample | B | 29% | auth_challenge, status_shift, body_divergence |
| 9 | ambiguous_denial | POST+JSON | 403 | ambiguous | different_sample | B | 29% | auth_challenge, status_shift, body_divergence |
| 10 | body_denial_signal | GET+Query | 200 | block_signal | different_sample | C | 27% | denial_phrase, body_divergence |
| 11 | body_denial_signal | POST+Form | 200 | block_signal | different_sample | C | 27% | denial_phrase, body_divergence |
| 12 | body_denial_signal | POST+JSON | 200 | block_signal | different_sample | C | 27% | denial_phrase, body_divergence |
| 13 | custom_status_signal | GET+Query | 418 | ambiguous | different_sample | D | 40% | status_shift, body_divergence |
| 14 | custom_status_signal | POST+Form | 418 | ambiguous | different_sample | D | 40% | status_shift, body_divergence |
| 15 | custom_status_signal | POST+JSON | 418 | ambiguous | different_sample | D | 40% | status_shift, body_divergence |
| 16 | unfollowed_redirect | GET+Query | 302 | redirect | different_sample | E | 9% | redirect, reflected, status_shift, body_divergence |
| 17 | unfollowed_redirect | POST+Form | 302 | redirect | different_sample | E | 9% | redirect, reflected, status_shift, body_divergence |
| 18 | unfollowed_redirect | POST+JSON | 302 | redirect | different_sample | E | 9% | redirect, reflected, status_shift, body_divergence |
| 19 | server_error | GET+Query | 503 | server_error | different_sample | F | 13% | server_error, status_shift, body_divergence |
| 20 | server_error | POST+Form | 503 | server_error | different_sample | F | 13% | server_error, status_shift, body_divergence |
| 21 | server_error | POST+JSON | 503 | server_error | different_sample | F | 13% | server_error, status_shift, body_divergence |
| 22 | vendor_name_only | GET+Query | 200 | no_block_signal | different_sample | G | 27% | vendor_string, body_divergence |
| 23 | vendor_name_only | POST+Form | 200 | no_block_signal | different_sample | G | 27% | vendor_string, body_divergence |
| 24 | vendor_name_only | POST+JSON | 200 | no_block_signal | different_sample | G | 27% | vendor_string, body_divergence |
| 25 | rate_limit_stop | GET+Query | 429 | rate_limited | different_sample | H | 14% | rate_limit, retry_after, status_shift, body_divergence |

6 unremarkable rows are omitted here; the CSV has every row.
