# Stored XSS in modified eCommerce Shopsoftware — `admin/shipping_status.php`

| Field | Value |
|---|---|
| Product | modified eCommerce Shopsoftware (modified-shop) |
| Vendor | https://www.modified-shop.org |
| Affected version | 3.3.0 rev 16825 and earlier |
| Component | Administration back-end, Shipping Status management |
| File | `admin/shipping_status.php` |
| Parameter | `shipping_status_name` (POST) |
| Vulnerability | Stored Cross-Site Scripting |
| CWE | CWE-79: Improper Neutralization of Input During Web Page Generation |
| CVSS 3.1 | 4.8 (Medium) — `CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N` |
| CVE ID | Pending |
| Discovered | 2026-11-12 |
| Researcher | macoy |

## Summary

The Shipping Status management screen of the modified eCommerce Shopsoftware
administration back-end is affected by a stored cross-site scripting issue. The
`shipping_status_name` value submitted when a shipping status is created or edited is
stored in the database and later written into several administration pages without HTML
output encoding. An authenticated administrator with access to the Shipping Status module
can store HTML/JavaScript that runs in the browser of any administrator who later opens
the affected pages.

## Technical details

### Input

`admin/shipping_status.php` reads the status name for each language from the POST body
and passes it through `xtc_db_prepare_input()`:

```php
$shipping_status_name_array = $_POST['shipping_status_name'];
// ...
$shipping_status_name_array[$language_id] =
    xtc_db_prepare_input($shipping_status_name_array[$language_id]);
```

`xtc_db_prepare_input()` (`inc/db_functions.inc.php`) only applies `trim()` and
`stripslashes()`. It does not encode or remove HTML.

### Storage

The value is written to `TABLE_SHIPPING_STATUS` with
`xtc_db_perform(TABLE_SHIPPING_STATUS, $sql_data_array)` on both the insert and the
update path.

### Output

The stored name is rendered without output encoding in `admin/shipping_status.php`:

| Location | Context |
|---|---|
| Line 183 | Status listing: `echo $shipping_status['shipping_status_name'];` |
| Line 251 | Deletion confirmation panel: `$oInfo->shipping_status_name` |
| Line 261 | Details panel heading: `$oInfo->shipping_status_name` |
| Line 267 | Per-language details: `xtc_get_shipping_status_name($oInfo->shipping_status_id, $languages[$i]['id'])` |

`xtc_get_shipping_status_name()` (`admin/includes/functions/general.php`) returns the
database value unchanged.

The edit form itself is not affected: `xtc_draw_input_field()` encodes the value placed in
the input's `value` attribute. The application also ships an output-encoding helper,
`xtc_db_output()`, but the locations above do not use it.

## Impact

Script execution in the origin of the shop back-end, in the session of the administrator
viewing the page. This can be used to perform back-end actions as that administrator or to
alter what the administrator sees. Exploitation requires an authenticated account with
access to the Shipping Status module and a second administrator to open the page.

## Remediation

Encode `shipping_status_name` at every location where it is written into HTML, for
example:

```php
echo htmlspecialchars($shipping_status['shipping_status_name'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
```

The other callers of `xtc_get_shipping_status_name()` should be reviewed for the same
pattern.

## References

- https://www.modified-shop.org
- https://github.com/modified-shop/modified-shop
- https://cwe.mitre.org/data/definitions/79.html

## Credit

Discovered by **macoy**.
