# Check the date on your packages

[A page](https://samuelrojas-dev.github.io/depquiet/) where you paste your `requirements.txt` or your code, and it shows
which of your packages ask for an AI model that is switched off, or soon will be. Everything happens in the browser: the
page has its data inside and asks nobody for anything.

```bash
pip install . packaging
python site/build.py --out dist      # index.html, ai-models.ics, data.json and card.png
python site/build.py --again         # first reads the packages that have a new version, about 1 minute
```

The [site workflow](../.github/workflows/site.yml) does it every day with `--again`, so a package that is fixed leaves
the shelf.

| | |
|---|---|
| `page.html`, `page.js`, `head.html` | the page. `look` in `page.js` finds the packages and the models in a text |
| `build.py` | puts it together: the models of [`depquiet models`](../docs/models.md), and what each version of a package asks for, from [the study](../research/2026-12-default-models/README.md#older-versions). When a maker announces new days, run `history.py` of the study again |
| `brings.json` | which popular packages bring one of those. `brings.py` writes it |
| `card.html`, `card.png` | the picture that goes with a link to the page |
| `fonts/` | Archivo and Doto, only the letters that the page has. Both have the SIL Open Font License 1.1 |
