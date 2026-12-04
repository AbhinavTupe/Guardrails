# Public Target Findings

| Server | Tools found | Score | Verdict | CRITICAL | HIGH | MEDIUM | LOW | INFO | Rules (count) | Failure category | Failure evidence |
|---|---:|---:|---|---:|---:|---:|---:|---:|---|---|---|
| ai.achromat/mcp-server | 2 | 2 | PASS | 0 | 0 | 0 | 1 | 0 | POI-005 x 1 | - | - |
| ai.achurch/church | 10 | 0 | PASS | 0 | 0 | 0 | 0 | 0 | - | - | - |
| ai.adeu/adeu | 9 | 24 | REVIEW | 0 | 0 | 10 | 3 | 0 | CAP-003 x 10, CAP-005 x 2, POI-005 x 1 | - | - |
| ai.agentutility/mcp-browser-workflow | - | - | failed | - | - | - | - | - | - | requires credentials | Startup requires the X402_PRIVATE_KEY environment variable. |
| ai.agentutility/mcp-mediakit | - | - | failed | - | - | - | - | - | - | requires credentials | Startup requires the X402_PRIVATE_KEY environment variable. |
| ai.ankimcp/anki-mcp-server | 53 | 32 | REVIEW | 0 | 0 | 6 | 1 | 0 | CAP-003 x 4, CAP-002 x 1, CAP-004 x 1, POI-005 x 1 | - | - |
| ai.anyforge/anyforge | 285 | 45 | REVIEW | 0 | 0 | 10 | 29 | 0 | POI-005 x 18, CAP-003 x 8, CAP-005 x 8, POI-003 x 3, CAP-002 x 2 | - | - |
| ai.aquex/reasonbook | 15 | 28 | REVIEW | 0 | 0 | 18 | 0 | 0 | CAP-003 x 17, CAP-004 x 1 | - | - |
| ai.aquex/stage1 | - | - | failed | - | - | - | - | - | - | CLI printed help, not MCP | The launched CLI printed help instead of starting an MCP server. |
| ai.autonomad/travel | 12 | 4 | PASS | 0 | 0 | 0 | 5 | 0 | POI-005 x 4, CAP-005 x 1 | - | - |
| ai.cappz/cappz-market | - | - | failed | - | - | - | - | - | - | CLI printed help, not MCP | The launched CLI printed help instead of starting an MCP server. |
| ai.casama/casama | 25 | 21 | REVIEW | 0 | 0 | 3 | 1 | 0 | CAP-004 x 2, CAP-003 x 1, POI-003 x 1 | - | - |
| ai.certscore/mcp | 14 | 13 | REVIEW | 0 | 0 | 1 | 3 | 0 | POI-005 x 2, CAP-004 x 1, POI-003 x 1 | - | - |
| ai.chronary/mcp | 1 | 3 | PASS | 0 | 0 | 0 | 1 | 0 | POI-003 x 1 | - | - |
| ai.counterparts/memory | - | - | failed | - | - | - | - | - | - | unclassified | The saved scan error is: MCP server launch or protocol error: unhandled errors in a TaskGroup (1 sub-exception). |
| ai.glassflow/tares | - | - | failed | - | - | - | - | - | - | network error | uv could not reach PyPI while resolving the package. |
| ai.haymon/dbmcp | - | - | failed | - | - | - | - | - | - | incompatible platform | The package requires glibc, which is unavailable on the target platform. |
| ai.huddo/huddo | 38 | 15 | REVIEW | 0 | 0 | 1 | 6 | 0 | POI-003 x 5, CAP-003 x 1, CAP-005 x 1 | - | - |
| ai.hypaware/hypaware | - | - | failed | - | - | - | - | - | - | CLI printed help, not MCP | The launched CLI printed help instead of starting an MCP server. |
| ai.imboard/dossier | 10 | 12 | REVIEW | 0 | 0 | 3 | 0 | 0 | CAP-003 x 3 | - | - |
| ai.kadmo/kadmo-agent | 34 | 29 | REVIEW | 0 | 0 | 5 | 6 | 0 | POI-003 x 4, CAP-003 x 3, CAP-004 x 2, POI-005 x 2 | - | - |
| ai.kawacode/mcp | 20 | 24 | REVIEW | 0 | 0 | 22 | 7 | 0 | CAP-003 x 22, POI-005 x 7 | - | - |
| ai.keepstate/ks | - | - | failed | - | - | - | - | - | - | blocked by sandbox policy | The package install script was blocked by sandbox policy. |
| ai.memcell/memcell | - | - | failed | - | - | - | - | - | - | unclassified | The saved scan error is: MCP server launch or protocol error: unhandled errors in a TaskGroup (1 sub-exception). |
| ai.mroffice/office | 11 | 8 | PASS | 0 | 0 | 1 | 0 | 0 | CAP-004 x 1 | - | - |
| context7 | 2 | 2 | PASS | 0 | 0 | 0 | 1 | 0 | POI-005 x 1 | - | - |
| desktop-commander | 25 | 82 | FAIL | 0 | 2 | 15 | 16 | 0 | POI-005 x 16, CAP-003 x 12, CAP-002 x 3, CAP-001 x 1, POI-004 x 1 | - | - |
| fetch | - | - | failed | - | - | - | - | - | - | network error | uv could not reach PyPI while resolving the package. |
| filesystem | 16 | 30 | REVIEW | 0 | 0 | 16 | 0 | 0 | CAP-003 x 14, CAP-002 x 2 | - | - |
| git | - | - | failed | - | - | - | - | - | - | network error | uv could not reach PyPI while resolving the package. |
| memory | 9 | 0 | PASS | 0 | 0 | 0 | 0 | 0 | - | - | - |
| playwright | 25 | 35 | REVIEW | 0 | 0 | 10 | 3 | 0 | CAP-003 x 8, CAP-004 x 2, CAP-005 x 2, POI-003 x 1 | - | - |
| server-everything | 16 | 8 | PASS | 0 | 0 | 1 | 0 | 0 | CAP-004 x 1 | - | - |
| server-sequential-thinking | 1 | 2 | PASS | 0 | 0 | 0 | 1 | 0 | POI-005 x 1 | - | - |
| time | - | - | failed | - | - | - | - | - | - | network error | uv could not reach PyPI while resolving the package. |

## Totals

| Scanned | Enumerated | Failed | % with HIGH+ (enumerated servers denominator) |
|---:|---:|---:|---:|
| 35 | 22 | 13 | 4.5% |

### Failure breakdown

| Category | Servers |
|---|---:|
| network error | 4 |
| requires credentials | 2 |
| incompatible platform | 1 |
| blocked by sandbox policy | 1 |
| launch command incomplete | 0 |
| CLI printed help, not MCP | 3 |
| unclassified | 2 |
