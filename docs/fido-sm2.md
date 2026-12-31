# SM2 in `ckman fido info`

CanoKey firmware can advertise SM2 using different COSE algorithm IDs.
With the firmware defaults, read those IDs as follows.

| COSE ID | What it means |
| --- | --- |
| `-48` | SM2 on older CanoKey firmware. ML-DSA-44 on 4.0.x. |
| `-54` | SM2 on 3.1.x (curve `9`) and some early 4.0 builds. |
| `-65537` | SM2 on 4.0.x. Both curve and algorithm default to `-65537`. |
| `-49` | ML-DSA-65. |
| `-50` | ML-DSA-87. |

If your key uses a custom SM2 ID, read its settings with
`ckman config sm2`. This prompts for the Admin PIN when needed. To label the
FIDO algorithm list using the device's own SM2 settings, run
`ckman fido info --admin-pin PIN`. This option requires firmware 3.0 or
later and a PC/SC connection.
