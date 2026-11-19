### Fixed

- **`Readiness.instance` is optional.** From core 1.11.2, `GET /readyz` names
  the answering instance (and `db_path`) only to a request signed by a
  read-tier operator key; a probe gets the status and the checks. The type
  declared `instance` as always present; it is now `instance?: string`.
