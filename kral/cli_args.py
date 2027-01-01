from .errors import KralError

BOOLEAN_FLAGS = {
    "help",
    "version",
    "json",
    "force",
    "all",
    "allow-private",
    "disallow-private",
    "confirm-authorized",
    "no-color",
}

GLOBAL_FLAGS = ("data-dir", "engagement", "json", "no-color", "help", "version")

SHORT_FLAGS = {"h": "help", "v": "version", "f": "force", "j": "json", "o": "output"}


def parse_argv(argv):
    parsed = {"positionals": [], "values": {}, "booleans": set()}
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--":
            parsed["positionals"].extend(argv[index + 1:])
            break
        if token == "-" or not token.startswith("-"):
            parsed["positionals"].append(token)
            index += 1
            continue

        if token.startswith("--"):
            body = token[2:]
            equals = body.find("=")
            raw_name = body if equals == -1 else body[:equals]
            name = raw_name.lower().replace("_", "-")
            if not name:
                raise KralError(f'Invalid option "{token}". Run "kral --help".')
            if name in BOOLEAN_FLAGS:
                if equals == -1:
                    parsed["booleans"].add(name)
                else:
                    value = body[equals + 1:].lower()
                    if value in ("true", "1", "yes"):
                        parsed["booleans"].add(name)
                    elif value in ("false", "0", "no"):
                        parsed["booleans"].discard(name)
                    else:
                        raise KralError(f'Option --{name} is a flag and does not take "{body[equals + 1:]}"')
                index += 1
                continue
            if equals != -1:
                value = body[equals + 1:]
            else:
                if index + 1 >= len(argv):
                    raise KralError(f"Option --{name} requires a value")
                index += 1
                value = argv[index]
            parsed["values"].setdefault(name, []).append(value)
            index += 1
            continue

        letter = token[1:2].lower()
        mapped = SHORT_FLAGS.get(letter)
        if not mapped or (len(token) > 2 and mapped != "output"):
            raise KralError(f'Unknown option "{token}". Run "kral --help".')
        if mapped == "output":
            if len(token) > 2:
                value = token[2:]
            else:
                if index + 1 >= len(argv):
                    raise KralError("Option -o/--output requires a value")
                index += 1
                value = argv[index]
            parsed["values"].setdefault("output", []).append(value)
        else:
            parsed["booleans"].add(mapped)
        index += 1

    return parsed


def get_flag(parsed, name):
    values = parsed["values"].get(name)
    if not values:
        return None
    return values[-1]


def get_flag_all(parsed, name):
    return parsed["values"].get(name, [])


def has_flag(parsed, name):
    return name in parsed["booleans"]


def assert_allowed(parsed, allowed):
    permitted = set(GLOBAL_FLAGS) | set(allowed)
    unknown = []
    for name in list(parsed["values"].keys()) + list(parsed["booleans"]):
        if name not in permitted and name not in unknown:
            unknown.append(name)
    if unknown:
        listed = ", ".join("--" + name for name in unknown)
        raise KralError(f"Unknown option{'s' if len(unknown) > 1 else ''}: {listed}. Run \"kral --help\".")
