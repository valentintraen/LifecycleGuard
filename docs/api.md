# API

The API lets an application read what LifecycleGuard knows, and start collections. It says the same thing as the pages: what is not known is
always written, and is never an empty list.

## Access

1. An admin creates a token in **Administration**, **API access**: one for each application, with its rights, its last day and
   its tags. It only sees the servers that have one of them: any other one "does not exist". Without tags, or when no server has one of them, every answer is an error 403. A token *Supervision only* has none, and does not need any.
2. The token is displayed once. The application sends it with each request:

```sh
curl -H "Authorization: Bearer $TOKEN" https://lifecycleguard.example.com/api/v1/servers/
```

| Rights | What it can do |
|---|---|
| Read | Every `GET` below, except `/api/v1/status/` |
| Read, and start collections | The same, and `POST /api/v1/collections/` |
| Supervision only | Only `GET /api/v1/status/`. It has no tag, and never sees a server |

Keep the token out of the addresses, the scripts and the logs. To replace it, create another one, then revoke the first. The collections that an
application requests are in the audit log, with the name of its token.

## Addresses

| Address | Content |
|---|---|
| `GET /api/v1/status/` | State of the application, for a supervision tool. See [Supervision](#supervision) |
| `GET /api/v1/servers/` | Servers. Filters: `q` (name or address), `tag` (number), `status` (`active`, `suspended`, `decommissioned`), `state` (`ended`, `ending`, `unknown`, `supported`, `partly`), `seen` (`late`) |
| `GET /api/v1/servers/<id>/` | One server |
| `GET /api/v1/servers/<id>/components/` | Its software: version, end of life, number of CVEs |
| `GET /api/v1/servers/<id>/cves/` | Its CVEs, and what could not be checked |
| `GET /api/v1/cves/<CVE>/` | Where a CVE is, such as `CVE-2026-0001`. Filter: `decommissioned`. See [Search](#search) |
| `GET /api/v1/software/` | Software of the servers, with their versions. Filters: `q` (part of the name), `decommissioned` |
| `GET /api/v1/software/<id>/servers/` | Servers that have it. Filters: `version`, `decommissioned`. `8.4` gives 8.4 and 8.4.21, never 8.40. `=8.4` is exact |
| `POST /api/v1/collections/` | Collect servers: `{"servers": [1, 2]}`, 1,000 at most |
| `GET /api/v1/collections/<id>/` | Follow a collection |

A list has `count`, `page`, `pages` and `results`, with 100 rows in a page, or 500 for the CVEs of a server. Ask for the next pages with `?page=2`: without them, a part is missing. Dates are in UTC.

## Supervision

`GET /api/v1/status/` tells a supervision tool if LifecycleGuard itself works. It needs a token *Supervision only*: the others do not open it.

```json
{"status": "problem", "checks": {"worker": "ok", "imports": "problem", "data": "ok"}}
```

| Check | `problem` | `unknown` |
|---|---|---|
| `worker` | It does not answer | It was never seen |
| `imports` | The last import of some public data failed, or is not complete | Some was never imported |
| `data` | Some public data is more than 7 days old, or more than one day for the NVD | Some was never imported |
| `backups` | Only there when the backups of the application are scheduled: the last one failed, is too old, or their folder cannot be used | None was ever made |

- The code is **200** when everything is `ok`, and **503** otherwise: most tools only need the code. `unknown` is not `ok`.
- The answer has no name of server, version, date or cause. The cause is on the page **Administration**, **System state**, which follows the same rules.
- When the database does not answer, the code is 503 too, with another content.
- It does not watch the collections of the servers, the job queue or the backups made with `deploy/backup.sh`. An import that an admin disabled gives old data after some days.
- Only `GET` is accepted: a tool that sends `HEAD` gets a 405.
- An answer 401 or 403 means a wrong, expired or revoked token, not a failure of the application.

An example for a tool that runs a command every 5 minutes:

```sh
curl -fsS -m 10 -o /dev/null -H "Authorization: Bearer $TOKEN" https://lifecycleguard.example.com/api/v1/status/
```

## What is not known

Read these fields before you conclude that a server is safe:

| Field | Meaning |
|---|---|
| `is_complete` | `false`: some CVEs may be missing. It is always the case for a server of the Red Hat family, whose database does not publish the CVEs without a fix, and of a version with an unimportant CVE that is perhaps exploited, because the NVD does not have it. It is the case too for an inactive component, which is no longer searched for |
| `not_checked` | For which software some CVEs may be missing, and why |
| `is_old` | `true`: no collection succeeded for 3 days, or never. The versions may have changed. A suspended server becomes old too. An empty list of software then says nothing |
| `is_outdated` | `true`: the server was collected before the last change of the catalog. A new software was perhaps not looked for, and `is_complete` is `false` |
| `is_decommissioned` | `true`: an admin said that this server no longer runs, on `decommissioned_at`, with the name of its author in `decommissioned_by`. It is never contacted, and is in no list or number, except when it is asked for. What it has is what its last collections found: its CVEs are not fixed |
| `decommissioned_servers` | Number of the decommissioned servers that have this CVE or this software. They are in no other number. `?decommissioned=yes` gives only them, and keeps this number. In the list of the servers: number of those that it leaves out, whatever the other filters |
| `decommissioned_undetermined_servers` | Number of the decommissioned servers, without those of the CVE above, that may have it: something was never compared, or could not be determined. Never read `decommissioned_servers: 0` without it |
| `undetermined_components` | Software that the last collection could not determine: the complete list |
| `set_aside_components` | Those of this list that were never seen on the server and that nothing suggests. They were not verified, they are not absent, and `is_complete` is `false`. They do not change the `state` |
| `unknown_versions` | Number of versions whose end of life is not known. They do not change the `state` of a server that has an ended one |
| `cves.counted_apart` | CVEs of a kernel without a known package. They are not in `open`, and `is_complete` is then `false` |
| `cves.open` | `null`: this version was not compared, or only with a part of the data and nothing was found. `is_complete` is then `false`. It is never 0 without a comparison: read `is_complete` too |
| `end_of_life` | `state` is `ended`, `ending`, `supported` or `unknown`, with a `reason`. `product`, `entered_by` and `follows_system` say where the date comes from. `note` says when only a paid support is left |
| `last_version_of_the_cycle` | `null` for a package of the distribution, which is corrected apart, and when the dates are those of another software |
| `is_last_of_its_cycle` | `null`: not known, or not compared because the distribution corrects its own version |
| `priority`, `epss`, `cvss` | `null`: there is no score, which does not mean that the CVE is harmless. `is_scored` says it too. A CVE known to be exploited is `P1` without any score. `cvss_version` is `2.0` when nobody published a more recent one. With `is_score_unreadable`, there is one, but it could not be read |
| `is_exploited` | `null`: not known |
| `data` | Date of the files that were compared. `is_old`: more than 7 days (one day for the NVD), or never imported. Without EPSS, only the CVEs known to be exploited can be P1 |

## CVEs

The most urgent open ones come first. A CVE is listed once for each software that it concerns, so `count` can be higher than in the pages.

| `state` | Meaning |
|---|---|
| `open` | To act on |
| `counted_apart` | Of a kernel without a known package, compared with the NVD: the distribution may have fixed it already. Never P1, nor known to be exploited |
| `not_concerned` | A person marked it. The reason, the author and the date are in the page of the CVE, and in the [search](#search) by CVE |
| `unimportant` | The distribution considers it so, and it is not known to be exploited |

| `result` | Meaning |
|---|---|
| `fixed` | An update of the distribution corrects it |
| `unfixed` | The distribution has no correction yet |
| `undetermined` | The distribution does not know |
| `affected`, `author` | The version is affected, according to the NVD or to the author of the software |
| `review` | A person has to check: the published data is not enough |
| `minor` | Unimportant for the distribution |

`is_unimportant_for_distribution` is `true` for each CVE that the distribution considers so. One that is known to be exploited is nevertheless `open`, with its real `result`.

## Search

Which servers does a CVE concern, and where is a software? The answers only have the servers that the tags of the token show.

**An empty `results` is not "no server is concerned".** Read `is_complete` first: only `true` says that every visible server in service was compared.
The decommissioned ones are apart: see `decommissioned_servers` and `decommissioned_undetermined_servers`.

`GET /api/v1/cves/<CVE>/` has one row for each version of a server, open or not:

| Field | Meaning |
|---|---|
| `is_known` | `false`: the CVE is not in the imported data of the NVD. It can be very recent, or not exist. `is_rejected`: it was withdrawn |
| `has_products` | `false`: nobody published which software it concerns, or its name is `n/a` or cannot be read, so no version could be compared with it. `is_complete` is then `false` too |
| `states` | Number of servers for each `state`. The same server can be in several |
| `not_checked` | Software of the servers for which CVEs may be missing, this one too: `component`, number of `versions` and `servers`, and `reasons` |
| `old_servers`, `undetermined_servers`, `empty_servers` | Servers not collected for 3 days, or never. Servers with software that the last collection could not determine. Servers where nothing was found |
| `set_aside_servers` | Servers with software set aside, also counted in `undetermined_servers` |
| `outdated_servers` | Servers collected before the last change of the catalog: a new software was perhaps not looked for |
| `is_active` | Of a software. `false`: it is no longer searched for, and its versions may have changed |
| `doubts` | Why this result can change, such as old data. `action`: what to do |
| `fixed_in` | Version with the fix. `null`: not known, which does not mean that there is none |
| `decision` | Reason, author and date, when a person marked it. If not, `null`. With `is_verified` at `false`, the server received this version after the decision: nobody looked at it |

`not_checked` is rarely empty: a version such as `latest` cannot be compared, for example. An empty `results` with `is_complete` at `false` means *not found, but not
excluded for this software*.

`GET /api/v1/software/` has the `id` that the next address needs, and for each version its number of servers, its end of life, its `open_cves` and its `cves_counted_apart`
(`null`: not compared, or only with a part of the data and nothing was found), with an `is_complete` for its CVEs. The `is_complete` of the answer says if a server can have this software without being counted. Without any result it is `false`: the software is
perhaps not in the catalog. An address that answers 404 does not say that nobody has the software, for the same reason.

`GET /api/v1/software/<id>/servers/` also has `undetermined`, the servers that perhaps have it, with the reason and `is_set_aside`, and `imprecise_versions`, the versions such as
`latest` or `v8.4.1` that the filter leaves out but that are perhaps the one asked for. The filter `version` is one version: a joker, a list or an operator is refused
with a 400. For a version that does not start with a digit, write `=`, such as `=r58`. `is_version_found` at `false` means that no server has this version. If it is more
than a simple number, such as `8.4-8.6`, `is_complete` is then `false` too: it was perhaps meant as a range.

Even complete, an answer only speaks about the software of the catalog. A library, or code included in another software, is not detected.

## Collections

A request that is accepted gives the code **202**: the collections run later. The answer of `POST /api/v1/collections/` has the number of new collections in `requested`, the active ones of these servers in `jobs`, and in `refused`
the servers that are not collected, with the reason. A collection has a `status`: `queued`, `running`, `done`, `failed` or `interrupted`. When it is
done, `undetermined` lists the software that could not be determined, each one with its `component` and its `reason`,
`aside` when it is set aside, `key`, the `id` of the software, and `causes`: `refused` (connection), `curl` (not installed) or `mute` (a command that said nothing).
`is_normal` at `false`: the server seemed to have a problem, and nothing was set aside.

## Errors

An error has a status and a text: `{"error": "…"}`. A status of 500 or more has no text that an application can read, except the 503 of [Supervision](#supervision).

| Status | Meaning |
|---|---|
| 400 | A filter, a page or the content is not right |
| 401 | No token, or a token that is wrong, revoked or too old |
| 403 | The token does not have this right, or it sees no server |
| 404 | The server, the software or the collection does not exist, or the CVE is not written as `CVE-2026-0001` |
| 405 | The other method is needed |
| 503 | Only for `/api/v1/status/`: something is not `ok`, or the database does not answer |

A new field can be added to version 1 at any time. From the version 1.0.0 of LifecycleGuard, a field is not removed or changed without a version 2.
