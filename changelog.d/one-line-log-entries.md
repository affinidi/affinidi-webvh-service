### Security — a logged value cannot start a log line of its own

- In the text log format, line breaks, other control characters and invisible
  format characters in a message or a field are written as escapes (`\n`,
  `\u{202e}`). A DID, a name or an error text that somebody else sent can no
  longer look like a separate log entry, or recolour or reorder one, at any
  level.
- The JSON format already escaped line breaks. It now writes the other control
  and invisible characters as JSON escapes too (`\u202e`). A parser reads the
  same text as before.
- **Visible change, if you read or parse text logs:** a message of the service
  itself that had several lines is now one line, with `\n` in it. Joiners and
  direction marks inside words (Persian, several Indian scripts, joined emoji)
  show as escapes; the letters stay.
