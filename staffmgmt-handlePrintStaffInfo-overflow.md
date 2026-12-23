# Stack Buffer Overflow in StaffManagementSystem — `handlePrintStaffInfo`

| Field | Value |
|---|---|
| Product | StaffManagementSystem |
| Vendor | Hippyll (https://github.com/Hippyll/StaffManagementSystem) |
| Affected version | up to commit `e86f42664ccfff9bcc515503ae68de28d811b74f` |
| Component | Server, "print staff info" request handler |
| File | `server/handleClient.c` |
| Function | `handlePrintStaffInfo` |
| Vulnerability | Stack-based buffer overflow |
| CWE | CWE-121 / CWE-787 (Out-of-bounds Write) |
| CVSS 3.1 | 8.1 (High) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CVE ID | Pending |
| Researcher | macoy |

## Summary

The server function `handlePrintStaffInfo` assembles a staff record into a fixed
160-byte stack buffer with `strcpy`/`strcat` and no bounds checking. The concatenated
fields exceed the buffer even with nominally-sized data, and can be made arbitrarily long
through the unbounded copy in `printStaffInfoTableByName`, producing a stack buffer
overflow in the server process.

## Technical details

`server/handleClient.c`:

```c
int handlePrintStaffInfo(struct smsOLServerCTL *pstServer, struct smsOLPDU *pdu)
{
    char staffname[NAME_LENGTH] = "";
    struct acceptStaffInfo *apt = NULL;
    char staffInfo[TOTAL_LENGTH] = "";          /* TOTAL_LENGTH = 160 */

    strncpy(staffname, pdu->buf, NAME_LENGTH);
    apt = printStaffInfoTableByName(pstServer->pdb, staffname);

    strcpy(staffInfo, apt->name);               /* no bounds check */
    strcat(staffInfo, " ");
    strcat(staffInfo, apt->address);
    strcat(staffInfo, " ");
    strcat(staffInfo, apt->level);
    /* ... age, id, salary, phone, email, separators ... */
```

`staffInfo` is `char[160]`. The eight concatenated fields are each
`char[NORMAL_LENGTH]` (20) in `struct acceptStaffInfo`, plus ten single-space separators:

```
8 * 19 (max chars per field) + 10 (separators) + 1 (NUL) = 163 > 160
```

so even fully-populated fixed-size fields overflow the buffer.

The overflow is not bounded by the field sizes. `printStaffInfoTableByName`
(`server/operationFunctions.c`) fills those fields from the database with:

```c
strncpy(apt->name, *(ppret + cols + 0), strlen(*(ppret + cols + 0)));
```

The length argument is `strlen(value)`, i.e. the full database value, not the destination
size, and no terminating NUL is guaranteed. A staff record whose stored fields are longer
than 20 bytes therefore yields `apt` fields that are themselves over-long and possibly
unterminated, so the subsequent `strcat` chain writes far past the 160-byte `staffInfo`
buffer on the stack.

## Trigger

1. A staff record is created (`addNewStaffInfo`) with field values whose combined length
   exceeds 160 bytes (individually possible because the insert path does not enforce the
   declared field sizes either).
2. An authenticated client sends a "print staff info" request (`SMS_PDU_TYPE` for staff
   info) naming that record.
3. `handlePrintStaffInfo` concatenates the fields into `staffInfo[160]`, overflowing the
   server's stack.

`apt` is also dereferenced without a NULL check; a lookup miss (`printStaffInfoTableByName`
returning NULL) crashes the server independently.

## Impact

Out-of-bounds write on the server stack, reachable over the network from an authenticated
client. This corrupts the saved return address / adjacent locals and leads at minimum to a
denial of service (server crash) and potentially to control-flow hijacking depending on
platform mitigations.

## Remediation

- Bound every copy to the destination size: use `snprintf` to build `staffInfo`, or
  `strncat` with the remaining space, and always NUL-terminate.
- In `printStaffInfoTableByName`, copy at most `NORMAL_LENGTH - 1` bytes and terminate:
  `strncpy(apt->name, src, NORMAL_LENGTH - 1); apt->name[NORMAL_LENGTH - 1] = '\0';`
- Check `apt != NULL` before use.
- Enforce field length limits on insert.

## References

- https://github.com/Hippyll/StaffManagementSystem
- https://cwe.mitre.org/data/definitions/121.html
- https://cwe.mitre.org/data/definitions/787.html

## Credit

Discovered by **macoy**.
