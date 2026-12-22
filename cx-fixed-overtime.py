#!/usr/bin/env python3
"""
Export the daily count of fixed vulnerabilities per Checkmarx One project to a CSV file.

Counts are written exactly as the analytics API returns them
(KPI fixedVulnerabilitiesBySeverityOvertime). They are running totals, so the
rows for different days should not be added together.

Examples:
  python cx-fixed-overtime.py
  python cx-fixed-overtime.py --projects "org/app1,org/app2" --scanners sast,sca
  python cx-fixed-overtime.py --startDate 2026-01-01 --endDate 2026-12-31

Connection settings are described in cx_config.py and .env.example.
"""
import argparse, csv, sys, time
from datetime import datetime, timedelta, timezone

import requests

from cx_config import add_config_args, load_config

SCANNERS = ("sast", "iac", "sca", "apisec", "dast", "containers", "secretdetection",
            "repohealth", "byor")
SEVERITIES = ("total", "critical", "high", "medium", "low", "info")
HEADERS = ("project name", "branch", "date", "time", *SEVERITIES)
KPI = "fixedVulnerabilitiesBySeverityOvertime"
UNKNOWN_BRANCH = ".unknown"
DEFAULT_DAYS = 90
PAGE_SIZE = 100
TIMEOUT = 60
MAX_ATTEMPTS = 4
RETRY_STATUSES = {429, 500, 502, 503, 504}


class ApiError(Exception):
    pass


class CxClient:
    def __init__(self, cfg):
        self.cfg = cfg
        self.session = requests.Session()
        self.token = None
        self.token_expires = 0.0

    def _send(self, method, url, **kwargs):
        """Send a request, retrying connection errors and temporary server errors."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                resp = self.session.request(method, url, timeout=TIMEOUT, **kwargs)
                if resp.status_code not in RETRY_STATUSES or attempt == MAX_ATTEMPTS:
                    return resp
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt == MAX_ATTEMPTS:
                    raise ApiError(f"{method} {url}: {e}") from e
            except requests.RequestException as e:
                raise ApiError(f"{method} {url}: {e}") from e
            time.sleep(2 ** attempt)

    @staticmethod
    def _json(resp):
        what = f"{resp.request.method} {resp.url.split('?')[0]}"
        if not resp.ok:
            raise ApiError(f"{what}: HTTP {resp.status_code} {resp.text[:300].strip()}")
        try:
            return resp.json()
        except ValueError as e:
            raise ApiError(f"{what}: response is not JSON") from e

    def _authenticate(self):
        """Exchange the API key or OAuth client for a short-lived access token."""
        data = self._json(self._send("POST", self.cfg.token_url, data=self.cfg.token_form))
        if not data.get("access_token"):
            raise ApiError("Authentication response has no access_token")
        self.token = data["access_token"]
        self.token_expires = time.monotonic() + data.get("expires_in", 300) - 60

    def _call(self, method, path, version, **kwargs):
        for retry in (False, True):
            if retry or time.monotonic() >= self.token_expires:
                self._authenticate()
            headers = {"Authorization": f"Bearer {self.token}", **version}
            resp = self._send(method, self.cfg.base + path, headers=headers, **kwargs)
            if resp.status_code != 401:
                break
        return self._json(resp)

    def projects(self, name=None):
        """All projects in the tenant, or those the API matches to `name`."""
        found, offset = {}, 0
        while True:
            params = {"offset": offset, "limit": PAGE_SIZE}
            if name is not None:
                params["name"] = name
            data = self._call("GET", "/api/projects/", {"Accept": "application/json; version=1.0"},
                              params=params)
            page = data.get("projects") or []
            found.update((p["id"], p) for p in page)
            offset += len(page)
            if not page or offset >= data.get("filteredTotalCount", 0):
                return list(found.values())

    def fixed_overtime(self, project, branch, scanners, start, end):
        """Return {date: {"time": epoch_ms, "total": n, "critical": n, ...}}."""
        body = {
            "projects": [project],
            "scanners": scanners,
            "timezone": "GMT",
            "startDate": f"{start}T00:00:00",
            "endDate": f"{end}T23:59:59",
            "kpi": KPI,
        }
        if branch:
            body["branchNames"] = [branch]
        data = self._call("POST", "/api/data_analytics/analyticsAPI/v1",
                          {"Accept": "application/json",
                           "Content-Type": "application/json; version=1.0"}, json=body)
        days = {}
        try:
            for series in data["distribution"] or []:
                label = series["label"].lower()
                if label not in SEVERITIES:
                    continue
                for point in series["values"] or []:
                    when = datetime.fromisoformat(point["date"]).date()
                    day = days.setdefault(when, {"time": int(point["time"])})
                    day[label] = int(point["value"])
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise ApiError(f"Unexpected analytics response: {e!r}") from e
        return days


def epoch_ms(day):
    """Midnight GMT of `day` as Unix epoch milliseconds, the format the API uses."""
    return int(datetime(day.year, day.month, day.day, tzinfo=timezone.utc).timestamp()) * 1000


def month_ranges(start, end):
    """Split start..end (inclusive) into ranges that each stay within one calendar month."""
    while start <= end:
        next_month = (start.replace(day=1) + timedelta(days=32)).replace(day=1)
        yield start, min(end, next_month - timedelta(days=1))
        start = next_month


def select_projects(client, names):
    if not names:
        return client.projects()
    selected = []
    for name in names:
        # The API's name filter also returns partial matches; keep only the exact one.
        matches = [p for p in client.projects(name) if p["name"] == name]
        if not matches:
            print(f"WARNING: project not found: {name}", file=sys.stderr)
        selected += matches
    return selected


def project_rows(client, project, scanners, start, end):
    name = project["name"]
    branch = project.get("mainBranch") or ""
    if branch == UNKNOWN_BRANCH:
        branch = ""
    days = {}
    for first, last in month_ranges(start, end):
        days.update(client.fixed_overtime(name, branch, scanners, first, last))
    rows = []
    for n in range((end - start).days + 1):
        day = start + timedelta(days=n)
        values = days.get(day, {})
        rows.append([name, branch or "all", day.isoformat(), values.get("time", epoch_ms(day)),
                     *(values.get(s, 0) for s in SEVERITIES)])
    return rows


def comma_list(text):
    items = list(dict.fromkeys(s.strip() for s in text.split(",") if s.strip()))
    if not items:
        raise argparse.ArgumentTypeError("expected a comma-separated list")
    return items


def scanner_list(text):
    items = comma_list(text.lower())
    bad = [s for s in items if s not in SCANNERS]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown scanner {', '.join(bad)} (choose from {', '.join(SCANNERS)})")
    return items


def iso_date(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a valid YYYY-MM-DD date") from None


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Export the daily count of fixed vulnerabilities per Checkmarx One project to CSV.")
    parser.add_argument("--projects", type=comma_list, metavar="NAMES",
                        help="comma-separated project names, exact match (default: all projects)")
    parser.add_argument("--scanners", type=scanner_list, default=["sast"], metavar="LIST",
                        help=f"comma-separated list from: {', '.join(SCANNERS)} (default: sast)")
    parser.add_argument("--startDate", type=iso_date, metavar="YYYY-MM-DD",
                        help=f"first day (default: {DEFAULT_DAYS} days ending on the end date)")
    parser.add_argument("--endDate", type=iso_date, metavar="YYYY-MM-DD",
                        help="last day (default: today, GMT); later days are never written")
    parser.add_argument("--output", metavar="PATH",
                        help="CSV file (default: cx-fixed-overtime_<start>_<end>.csv)")
    add_config_args(parser)
    args = parser.parse_args(argv)

    today = datetime.now(timezone.utc).date()
    end = args.endDate or today
    start = args.startDate or end - timedelta(days=DEFAULT_DAYS - 1)
    if start > end:
        parser.error(f"--startDate {start} is after the end date {end}")
    if start > today:
        parser.error(f"--startDate {start} is in the future")
    args.startDate, args.endDate = start, min(end, today)
    return args


def main():
    args = parse_args()
    start, end = args.startDate, args.endDate
    output = args.output or f"cx-fixed-overtime_{start}_{end}.csv"
    client = CxClient(load_config(args.env_file))

    try:
        projects = select_projects(client, args.projects)
    except ApiError as e:
        sys.exit(f"ERROR: {e}")
    if not projects:
        sys.exit("ERROR: no projects to report on")

    print(f"{len(projects)} project(s), {start} to {end}, scanners: {', '.join(args.scanners)}")
    failed = []
    try:
        with open(output, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow([f"Scanners: {', '.join(args.scanners)}"])
            writer.writerow(HEADERS)
            for n, project in enumerate(projects, 1):
                print(f"[{n}/{len(projects)}] {project['name']}")
                try:
                    # Written only once complete, so a failed project leaves no partial rows.
                    writer.writerows(project_rows(client, project, args.scanners, start, end))
                except ApiError as e:
                    print(f"  ERROR: {e}", file=sys.stderr)
                    failed.append(project["name"])
    except OSError as e:
        sys.exit(f"ERROR: cannot write {output}: {e}")

    print(f"Wrote {output}")
    if failed:
        sys.exit(f"ERROR: {len(failed)} project(s) failed and are not in the CSV: {', '.join(failed)}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Interrupted; the CSV file may be incomplete")
