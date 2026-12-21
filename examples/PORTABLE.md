# Splunk Discovery Tool · Show How It Works

Open [the walkthrough](show-how-it-works.html) in a browser, even offline. Follow a
dashboard dependency, explain a changing count or review a four-panel dashboard.
The sample data is synthetic. The HTML file contains its own copy of the MIT license.

## Build something of your own

With Python 3.11 or newer, open a terminal in this folder. No package installation,
Splunk access, model or Discovery service is needed.

```sh
python3 -B -S -m unittest examples.recipes.test_recipes examples.recipes.test_burst examples.test_connection_skills -v
python3 -B -S -m examples.connection_skills
python3 -B -S -m examples.recipes 2
python3 -B -S -m examples.recipes 12 > evidence.html
python3 -B -S -m examples.recipes.burst
```

Expect 20 passing checks, a comparison of two synthetic tool catalogs, 120 requests with nine failures, a local HTML
card and two hypothetical five-minute alert schedules. Open the card with
your browser. See the [recipe catalog](examples/recipes/README.md)
for matching source files, assumptions and failure cases.

Try asking a different question of the same events. Keep the original inputs
unchanged, use the response to cross-check your calculation, and state what would
change your conclusion. You can import the Python files directly from this folder.
Keep the [MIT copyright and permission notice](LICENSE) with copies and substantial
portions. This kit contains only the examples. The main application and live
connectors are separate.


## Compare two Splunk MCP connections

Run `python3 -B -S -m examples.connection_skills`. The second fixture adds
Constellation planning and source inspection. Search and Index Freshness stay
the same. Try removing the second caller identity to see the result become
unverified. No network or credentials are involved.

[The reusable code](examples/connection_skills.py) accepts decisions from a
trusted checker. It never invokes tools or sends evidence from one connection
to another. [The tests](examples/test_connection_skills.py) include unavailable
tools, a disabled integration and untrusted descriptions. Keep the MIT notice
if you reuse the code.
