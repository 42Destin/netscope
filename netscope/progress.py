import sys


def make_bar(width=28):
    state = {"shown": False}

    def render(pct, task):
        if pct is None:
            line = f"  scanning... {task}"
        else:
            filled = int(width * pct / 100)
            line = f"  [{'#' * filled}{'-' * (width - filled)}] {pct:5.1f}%  {task}"
        sys.stderr.write("\r" + line[:74].ljust(74))
        sys.stderr.flush()
        state["shown"] = True

    def clear():
        if state["shown"]:
            sys.stderr.write("\r" + " " * 74 + "\r")
            sys.stderr.flush()

    return render, clear
