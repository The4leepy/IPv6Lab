///|
const MAX_LOG_BYTES = 1_048_576

///|
/// Release metadata: keep TOOL_VERSION aligned with moon.mod. The CLI
/// black-box test checks both the module manifest and the report schema.
/// Embedding it makes the executable independent of its working directory.
const TOOL_VERSION = "0.1.0"

///|
const REPORT_SCHEMA_VERSION = 1

///|
let usage : String = "Usage: logcheck <log-file> [--address present|absent|unknown] [--route present|absent|unknown] [--json]\n       logcheck --help | --version\nRead a local UTF-8 regular file (max 1 MiB); no capture or network access.\nExit: 0 report/help/version; 2 invalid arguments; 3 file/read/encoding error."

///|
priv suberror CliError {
  InvalidArguments
  NotRegular
  TooLarge
  ChangedDuringRead
  InvalidUtf8
}

///|
priv struct Options {
  path : String
  address : Bool?
  route : Bool?
  json : Bool
}

///|
fn snapshot(value : String) -> Bool? raise CliError {
  match value {
    "present" => Some(true)
    "absent" => Some(false)
    "unknown" => None
    _ => raise InvalidArguments
  }
}

///|
fn parse_options(args : ArrayView[String]) -> Options raise CliError {
  guard args is [path, .. rest] else { raise InvalidArguments }
  guard path != "" && !path.has_prefix("--") else { raise InvalidArguments }
  let mut address = None
  let mut route = None
  let mut address_set = false
  let mut route_set = false
  let mut json = false
  for remaining = rest {
    match remaining {
      [] => break
      ["--address", value, .. tail] => {
        guard !address_set else { raise InvalidArguments }
        address = snapshot(value)
        address_set = true
        continue tail
      }
      ["--route", value, .. tail] => {
        guard !route_set else { raise InvalidArguments }
        route = snapshot(value)
        route_set = true
        continue tail
      }
      ["--json", .. tail] => {
        guard !json else { raise InvalidArguments }
        json = true
        continue tail
      }
      _ => raise InvalidArguments
    }
  }
  { path, address, route, json, }
}

///|
/// Read a trusted local regular file. Reject symlink, pipe and directory paths.
/// Bound allocation by the initial size and reject growth/shrink during read.
async fn read_capture(path : String) -> String {
  guard @fs.kind(path, follow_symlink=false) is Regular else {
    raise NotRegular
  }
  let file = @fs.open(path, mode=ReadOnly)
  defer file.close()
  guard file.kind() is Regular else { raise NotRegular }
  let size = file.size()
  guard size >= 0L && size <= MAX_LOG_BYTES.to_int64() else { raise TooLarge }
  let bytes = file.read_exactly(size.to_int())
  guard file.read() is None else { raise ChangedDuringRead }
  @utf8.decode(bytes[:]) catch {
    _ => raise InvalidUtf8
  }
}

///|
fn warning_codes(counts : @lib.CaptureCounts) -> Array[String] {
  let warnings : Array[String] = []
  if counts.router_solicitations == 0U && counts.router_advertisements == 0U {
    warnings.push("no_supported_summary")
  }
  if counts.malformed_candidates > 0U {
    warnings.push("malformed_candidate_lines")
  }
  warnings
}

///|
fn snapshot_json(value : Bool?) -> Json {
  match value {
    Some(v) => Json::boolean(v)
    None => Json::null()
  }
}

///|
/// The schema carries explicit unknown snapshots and stable finding codes.
/// Never include the original log text or the local input path.
fn report_json(counts : @lib.CaptureCounts, opts : Options) -> Json {
  let evidence = counts.to_evidence(opts.address, opts.route)
  let findings = @lib.analyze(evidence).map(fn(finding) {
    let item : Json = {
      "code": Json::string(finding.code()),
      "message": Json::string(finding.message()),
    }
    item
  })
  {
    "schema_version": REPORT_SCHEMA_VERSION,
    "sample_kind": "offline_text",
    "reachability_tested": false,
    "counts": {
      "router_solicitations": Json(counts.router_solicitations),
      "router_advertisements": Json(counts.router_advertisements),
      "malformed_candidates": Json(counts.malformed_candidates),
      "ignored_nonblank_lines": Json(counts.ignored_nonblank_lines),
    },
    "snapshots": {
      "non_link_local_address": snapshot_json(opts.address),
      "default_route": snapshot_json(opts.route),
    },
    "finding_records": Json::array(findings),
    "warning_codes": Json::array(
      warning_codes(counts).map(fn(code) { Json::string(code) }),
    ),
  }
}

///|
fn print_report(text : String, opts : Options) -> Unit {
  let counts = @lib.parse_capture(text)
  if opts.json {
    println(report_json(counts, opts).stringify())
    return
  }
  println("IPv6 capture text report (not live connectivity)")
  println(
    "RS=\{counts.router_solicitations} RA=\{counts.router_advertisements} malformed=\{counts.malformed_candidates} ignored=\{counts.ignored_nonblank_lines}",
  )
  for code in warning_codes(counts) {
    match code {
      "no_supported_summary" =>
        println(
          "Warning: no supported RS/RA summary recognized; sample may be empty or unsupported.",
        )
      "malformed_candidate_lines" =>
        println("Warning: malformed candidate lines were not counted.")
      _ => ()
    }
  }
  for finding in @lib.analyze(counts.to_evidence(opts.address, opts.route)) {
    println(finding.message())
  }
}

///|
async fn main {
  let args = @env.args()[1:]
  if args is ["--help"] || args is ["-h"] {
    println(usage)
    return
  }
  if args is ["--version"] {
    println("IPv6Lab \{TOOL_VERSION} (JSON schema v\{REPORT_SCHEMA_VERSION})")
    return
  }
  let opts = parse_options(args) catch {
    _ => {
      @stdio.stderr.text.write_string(
        "Error: invalid arguments.\n" + usage + "\n",
      )
      @env.exit(2)
    }
  }
  let text = read_capture(opts.path) catch {
    NotRegular => {
      @stdio.stderr.text.write_string(
        "Error: input must be a regular file, not a symlink, directory or special file.\n",
      )
      @env.exit(3)
    }
    TooLarge => {
      @stdio.stderr.text.write_string("Error: input exceeds 1 MiB limit.\n")
      @env.exit(3)
    }
    InvalidUtf8 => {
      @stdio.stderr.text.write_string("Error: input is not valid UTF-8.\n")
      @env.exit(3)
    }
    ChangedDuringRead => {
      @stdio.stderr.text.write_string(
        "Error: file size changed during reading.\n",
      )
      @env.exit(3)
    }
    _ => {
      @stdio.stderr.text.write_string(
        "Error: cannot read input file (missing, inaccessible, or changed).\n",
      )
      @env.exit(3)
    }
  }
  print_report(text, opts)
}
