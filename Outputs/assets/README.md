# HTML report assets

Third-party files embedded in the HTML report when `EmbedAssets` is used
(`Get-ORCAReport -EmbedAssets`, or `Invoke-ORCA -OutputOptions @{HTML=@{EmbedAssets=$true}}`).
They are byte-for-byte copies of the files the report otherwise loads from public CDNs, with one
exception: for Font Awesome, the CDN tag loads `all.js` and this folder ships `all.min.js` from the
same release. The hashes below are those of the files in this folder; except for Font Awesome, they
are also the integrity hashes used in the CDN `<script>`/`<link>` tags.

| File | Library | Version | Source | License | SHA-384 (SRI) |
|---|---|---|---|---|---|
| `popper.min.js` | Popper | 2.11.7 | `cdn.jsdelivr.net/npm/@popperjs/core@2.11.7/dist/umd/popper.min.js` | MIT | `zYPOMqeu1DAVkHiLqWBUTcbYfZ8osu1Nd6Z89ify25QV9guujx43ITvfi12/QExE` |
| `bootstrap.min.css` | Bootstrap | 5.3.0-alpha3 | `cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha3/dist/css/bootstrap.min.css` | MIT | `KK94CHFLLe+nY2dmCWGMq91rCGa5gtU4mk92HdvYe+M/SXH301p5ILy+dN9+nJOZ` |
| `bootstrap.bundle.min.js` | Bootstrap | 5.3.0-alpha3 | `cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha3/dist/js/bootstrap.bundle.min.js` | MIT | `ENjdO4Dr2bkBIFxQpeoTz1HIcje39Wm4jDKdf19U8gI4ddQ3GYNS7NTKfAdVQSZe` |
| `jquery-3.3.1.slim.min.js` | jQuery | 3.3.1 | `code.jquery.com/jquery-3.3.1.slim.min.js` | MIT | `q8i/X+965DzO0rT7abK41JStQIAqVgRVzpbzo5smXKp4YfRvH+8abtTE1Pi6jizo` |
| `fontawesome-all.min.js` | Font Awesome Free | 5.11.2 | `cdnjs.cloudflare.com/ajax/libs/font-awesome/5.11.2/js/all.min.js` | Icons CC BY 4.0, code MIT | `b3ua1l97aVGAPEIe48b4TC60WUQbQaGi2jqAWM90y0OZXZeyaTCWtBTKtjW2GXG1` |
| `chart.umd.min.js` | Chart.js | 4.6.1 | `cdn.jsdelivr.net/npm/chart.js@4.6.1/dist/chart.umd.min.js` | MIT | `Emf5ZVIUiarAdhkgtqK+5/Z5qIvM6QoVrS+qAVtfyZVuD5lIHrac0me485+Antp0` |
| `moment.min.js` | Moment.js | 2.27.0 | `cdn.jsdelivr.net/npm/moment@2.27.0/min/moment.min.js` | MIT | `2B/wBCdjAUU/YBoPNyeMGxfXWhtxcQaDnAg02ilzQ6Y2Zqq9XalRKILiKDNj75ow` |
| `chartjs-adapter-moment.min.js` | chartjs-adapter-moment | 0.1.1 | `cdn.jsdelivr.net/npm/chartjs-adapter-moment@0.1.1/dist/chartjs-adapter-moment.min.js` | MIT | `6UnKNJH54wbUPT5gmb/LwfUhVC1HOY0rhT8pzkd8HckDGBPuCw6dc4NhIgEf5Tjo` |

Only the Font Awesome JavaScript is embedded: it renders the icons as inline SVG and injects its own CSS,
so the web fonts referenced by `all.min.css` are not needed. The Font Awesome Free license
requires attribution for the icons; the attribution header is kept at the top of the file.

License texts are in [`licenses/`](licenses/). When updating a library, update the file, the CDN tag and its
integrity hash in `Outputs/output-html.ps1`, and this table, together.
