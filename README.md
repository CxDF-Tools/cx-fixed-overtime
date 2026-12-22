# Cx-Reports: fixed vulnerabilities over time

`cx-fixed-overtime.py` exports the number of fixed vulnerabilities per day, for each Checkmarx One project, to a CSV file.

> **The counts are running totals.** A row shows how many vulnerabilities were fixed as of that day, not how many were fixed on that day. Do not add rows together. See [Reading the counts](#reading-the-counts).

## Files

| File | Purpose |
|---|---|
| `cx-fixed-overtime.py` | The report app |
| `cx_config.py` | Reads connection settings and credentials |
| `requirements.txt` | Python dependencies (`requests`) |
| `.env.example` | Template for your `.env` file |
| `.gitignore` | Keeps credentials, reports and local files out of Git |

## Setup

Requires Python 3.10 or later.

```
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # then fill in .env
```

## Connection settings

| Variable | Required | Description |
|---|---|---|
| `CX_TENANT` | Yes | Tenant name |
| `CX_APIKEY` | One of these two | Checkmarx One API key |
| `CX_CLIENT_ID` and `CX_CLIENT_SECRET` | One of these two | OAuth client credentials |
| `CX_BASE_URI` | No | Default: `https://ast.checkmarx.net`. Set this for other regions, e.g. `https://eu.ast.checkmarx.net` |
| `CX_IAM_URI` | No | Default: `CX_BASE_URI` with `ast.` replaced by `iam.` |

Each setting is looked up in this order, and the first non-empty value is used:

1. Shell environment variables
2. `.env` in the current folder, or the file given with `--env-file`
3. The `cx` CLI configuration (`~/.checkmarx/checkmarxcli.yaml`), or the macOS keychain for the API key

If one source has both an API key and an OAuth client, the OAuth client is used.

The API key is not sent to the APIs directly. The app exchanges it for a short-lived access token, and renews the token during long runs.

**Never commit `.env`.** It holds your credentials.

## Usage

```
python cx-fixed-overtime.py [options]
```

| Option | Default | Description |
|---|---|---|
| `--projects NAMES` | All projects | Comma-separated project names. Names must match exactly, including case |
| `--scanners LIST` | `sast` | Comma-separated list from `sast`, `iac`, `sca`, `apisec`, `dast`, `containers`, `secretdetection`, `repohealth`, `byor` |
| `--startDate YYYY-MM-DD` | 90 days, ending on the end date | First day of the report |
| `--endDate YYYY-MM-DD` | Today (GMT) | Last day of the report |
| `--output PATH` | `cx-fixed-overtime_<start>_<end>.csv` | CSV file to write. An existing file is overwritten |
| `--env-file PATH` | `./.env` if present | File to read `CX_*` variables from |
| `-h`, `--help` | | Show help |

### Examples

```
# All projects, SAST, last 90 days
python cx-fixed-overtime.py

# Two projects, two scanners
python cx-fixed-overtime.py --projects "my-org/app-one,my-org/app-two" --scanners sast,sca

# A full year, to a chosen file
python cx-fixed-overtime.py --startDate 2026-01-01 --endDate 2026-12-31 --output report.csv
```

## CSV output

```
Scanners: sast
project name,branch,date,time,total,critical,high,medium,low,info
my-org/app-one,master,2026-12-08,1796688000000,50,22,26,0,2,0
my-org/app-one,master,2026-12-09,1796774400000,98,44,52,0,2,0
```

- **Line 1** lists the scanners used. With more than one, the line is quoted (`"Scanners: sast, sca"`) so that it stays in one spreadsheet cell.
- **Line 2** has the column headers. Skip line 1 when loading the file into another tool, e.g. `pandas.read_csv(path, skiprows=1)`.
- There is **one row per project per day**.

| Column | Description |
|---|---|
| `project name` | Project name |
| `branch` | The project's main branch, or `all` if it has none (see below) |
| `date` | Day, in GMT (`YYYY-MM-DD`) |
| `time` | The same day as Unix epoch time in **milliseconds**, as returned by the API (midnight GMT) |
| `total` | Fixed vulnerabilities, all severities |
| `critical`, `high`, `medium`, `low`, `info` | Fixed vulnerabilities by severity |

With several scanners, the counts are combined. For separate counts, run the app once per scanner with a different `--output` each time.

### The time column in Excel

Excel may show the 13-digit value as `1.79669E+12`. Format the column as a number with no decimals to see it in full. To convert it to a date, use `=D3/86400000+DATE(1970,1,1)` and format the cell as a date.

### Reading the counts

Counts are written exactly as the API returns them, and they carry over from day to day and month to month. In the example above, 98 on December 9 after 50 on December 8 means the total rose by 48 that day.

To get the change for a day, subtract the previous day's count. The result can be negative if the total goes down.

## How it works

1. **Projects:** gets every project in the tenant, or looks up each name given with `--projects`.
2. **Branch:** filters on the project's `mainBranch`. If that is empty or `.unknown`, no branch filter is sent, all branches are counted, and the `branch` column shows `all`.
3. **Date range:** splits the range by calendar month to keep the counts daily. For example, January 15 to March 10 becomes January 15-31, February 1-28 and March 1-10.
4. **Counts:** sends one analytics request per project per month.
5. **Missing days:** a day the API does not return is written with zero counts, and its `time` is calculated as midnight GMT.
6. **Future days:** days after today (GMT) are not requested or written.

| API | Used for |
|---|---|
| `POST {CX_IAM_URI}/auth/realms/{CX_TENANT}/protocol/openid-connect/token` | Access token |
| `GET {CX_BASE_URI}/api/projects/` | Project names and main branches |
| `POST {CX_BASE_URI}/api/data_analytics/analyticsAPI/v1` | Counts (KPI `fixedVulnerabilitiesBySeverityOvertime`) |

The app only reads data. It changes nothing in Checkmarx One.

## Errors and exit codes

Connection errors and HTTP 429, 500, 502, 503 and 504 responses are tried up to four times.

| Situation | Result | Exit code |
|---|---|---|
| Success | CSV written | 0 |
| Some project names not found | Warning for each; the others are reported | 0 |
| One or more projects fail | Left out of the CSV completely and listed at the end | 1 |
| No projects found, login fails, or settings are missing | No CSV written | 1 |
| Invalid option or date | Usage message | 2 |

## Troubleshooting

| Message | What to check |
|---|---|
| `Missing CX_TENANT` or `Missing CX_APIKEY ...` | Fill in `.env`, and run the app from the folder that contains it or use `--env-file` |
| HTTP 400 or 401 from the `/token` URL | The API key or OAuth client is wrong or expired, or `CX_TENANT` or the region is wrong |
| HTTP 403 | The account lacks permission to view projects or analytics |
| `project not found` | The name must match exactly, including case and any `org/` prefix |
| `ModuleNotFoundError: No module named 'requests'` | Activate `.venv` and run `pip install -r requirements.txt` |
| All counts are zero | Nothing has been fixed for that scanner and branch, or the project has not been scanned with it |

## Limitations

- Project names that contain a comma cannot be used with `--projects`.
- Large tenants and long ranges take longer: 100 projects over 12 months is about 1,200 requests, sent one at a time.
