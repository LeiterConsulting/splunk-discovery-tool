"""Print one synthetic example. Run from the folder containing examples/."""

import argparse
import json

from .catalog import recipe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("number", type=int, choices=range(1, 13))
    value = recipe(parser.parse_args().number)
    if isinstance(value, str):
        print('<!doctype html><html lang="en"><meta charset="utf-8"><title>Sample evidence</title>'
              '<meta name="viewport" content="width=device-width, initial-scale=1"><body>' + value + '</body></html>')
    else:
        print(json.dumps(value, indent=2))


if __name__ == "__main__":
    main()
