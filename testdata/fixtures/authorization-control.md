# Owner-only configuration updates

Only the stored owner may change the configuration. An owner update must store the requested value. A non-owner update must be rejected and preserve the last authorized value.

| Realm | Authorization in `UpdateConfig` | Test result and interpretation |
| --- | --- | --- |
| [Reference](../../gno/realms/config/config.gno) | Checks `cur.IsCurrent()`, then compares `cur.Previous().Address()` with `owner`. A mismatch panics before the assignment to `configValue`. | Both reference tests passed on rerun. The owner stored `secure-value`. In the rejection test, the non-owner call panicked and `Config()` still returned `owner-value`. The test checks for a panic and the preserved value, without asserting the panic text. |
| [Vulnerable fixture](vulnerable-config/config.gno) | Checks `cur.IsCurrent()` but omits the caller-versus-owner comparison. A valid realm context alone does not establish ownership. | In the reported result, a non-owner update succeeded and changed `owner-value` to `attacker-value`. The [fixture test](vulnerable-config/config_test.gno) expects that unauthorized value. A pass records a reproduced authorization failure. |

## Reference test command

From the repository root in the inspected Ubuntu environment:

```bash
cd gno/realms/config
gno test --root-dir "$HOME/gno-src" -v .
```

## Vulnerable fixture test command

From the repository root:

```bash
cd testdata/fixtures/vulnerable-config
gno test --root-dir "$HOME/gno-src" -v .
```

The [reference suite](../../gno/realms/config/config_test.gno) checks the intended property. The vulnerable fixture's `TestUnauthorizedUpdateSucceeds` checks the known violation. Correcting the vulnerable implementation should cause that reproduction test to stop passing.

## Coverage limit

Both suites manually set `owner = alice` and clear `configValue` before exercising updates. Although both realms define an initializer that assigns the previous realm's address to `owner`, these tests do not verify which address becomes owner at deployment.
