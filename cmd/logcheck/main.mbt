///|
const MAX_LOG_BYTES = 1_048_576

///|
let usage : String = "Usage: logcheck <log-file> [--address present|absent|unknown] [--route present|absent|unknown]\nRead a local UTF-8 regular file (max 1 MiB); no capture or network access.\nExit: 0 report/help; 2 invalid arguments; 3 file/read/encoding error."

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
      _ => raise InvalidArguments
    }
  }
  { path, address, route, }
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
fn print_report(text : String, opts : Options) -> Unit {
  let counts = @lib.parse_capture(text)
  println("IPv6 capture text report (not live connectivity)")
  println(
    "RS=\{counts.router_solicitations} RA=\{counts.router_advertisements} malformed=\{counts.malformed_candidates} ignored=\{counts.ignored_nonblank_lines}",
  )
  if counts.router_solicitations == 0U && counts.router_advertisements == 0U {
    println(
      "Warning: no supported RS/RA summary recognized; sample may be empty or unsupported.",
    )
  }
  if counts.malformed_candidates > 0U {
    println("Warning: malformed candidate lines were not counted.")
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
