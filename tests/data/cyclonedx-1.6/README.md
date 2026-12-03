# Pinned CycloneDX 1.6 validation data

These unmodified upstream data files support offline aggregation tests.
Source: [CycloneDX/specification](https://github.com/CycloneDX/specification/tree/55343ba19dee1785acf1ce9191540d5fd7b590db).
Pinned commit: `55343ba19dee1785acf1ce9191540d5fd7b590db` (the `1.6` release line
observed during this task).

| Local file | Upstream path | SHA-256 |
| --- | --- | --- |
| `bom-1.6.schema.json` | `schema/bom-1.6.schema.json` | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` |
| `spdx.schema.json` | `schema/spdx.schema.json` | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` |
| `jsf-0.82.schema.json` | `schema/jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `LICENSE` | `LICENSE` | `6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae` |

The upstream schema comments and attribution are preserved, including the JSON
Signature Format attribution to Anders Rundgren / OpenKeyStore. These files use
the upstream Apache License 2.0 copied in this directory. The QuantaShield
repository's original AGPL-3.0 license remains unchanged.

Tests register both HTTP and HTTPS schema identifiers locally and disable
retrieval. No test downloads resources or installs a dependency. These resources
are test fixtures, not a runtime schema-discovery mechanism.
