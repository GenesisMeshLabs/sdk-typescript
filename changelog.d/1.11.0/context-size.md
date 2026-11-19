### Fixed

- **`boundary.evaluate` leaves the size of a context to the NA.** It applied
  the 16 KB limit of evidence metadata to the whole evaluation context and
  refused a larger one as `evidence_secret_material`, though the NA takes
  64 KB of `request_parameters` plus `attributes` (`invalid_context` beyond
  that, from core 1.11.2). `governedAction` and `urgentAction` evaluate
  through the same call. The secret-material check of a context is unchanged;
  a break-glass record still limits the context it carries (about 14 KB with
  its justification, inside the 16 KB of a record's metadata).
