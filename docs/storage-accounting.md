# Reading CanoKey storage usage

Run `ckman config info` to see the key's storage figures. Older firmware may
require the Admin PIN. Some firmware versions show only the flash total.

| Field | What it measures |
| --- | --- |
| Flash usage | Allocated space and total capacity of the device filesystem, in KiB. |
| Applet storage | Bytes stored by each listed applet. Empty slots contribute zero. |
| Filesystem overhead/other | Space used by the filesystem itself, unused space within allocated blocks, and data outside the applet breakdown. |

Use the flash total to see how much filesystem capacity is in use. Applet
sizes help you see where your data is stored. The space reclaimed by deleting
a credential can differ from its listed size because the filesystem allocates
space in blocks.
