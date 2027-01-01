# Splunk Discovery Tool · Show How It Works

Open [the walkthrough](show-how-it-works.html) in a browser. Everything runs
offline with synthetic data. No model, Splunk account or installation is required.

1. **Discover** · Follow **Web health** to **Error watch**. Inspect its SPL
   before changing the saved search. The second report includes a missing
   dashboard definition and an enabled search with an unknown owner.
2. **Investigate** · Select **checkout** to see six failures among 60 requests.
   **Try a two-row limit** omits checkout. Compare the partial result with the
   original nine failures in 120 requests.
3. **Create** · Check the four calculations against the original hour.
   Choose **Mark panel reviewed** for each, then **View shift brief**.
   Nothing is sent or saved. Reloading clears the reviews.

**Use the Python code** opens a working snippet for each step. Save it in this
folder beside `examples/`. The HTML file can travel separately for a demo.
It includes the MIT license and all data needed to explore the examples.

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
