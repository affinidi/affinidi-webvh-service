### Breaking — unused `did-hosting-common` items removed

Nothing in this workspace or its known consumers used these, so they are gone:

- `did::SERVICE_TYPE_WEBVH_HOSTING` and `did::SERVICE_TYPE_TRUST_TASK_HTTPS`.
  The `WebVHHosting` and `TrustTaskHTTPS` service types themselves are
  unchanged: `add_webvh_hosting_service` and `add_trust_task_https_service`
  still write them.
- `WitnessClient::list_keys` and `WitnessClient::delete_key`. The witness's
  `webvh/witness/key/list/0.1` and `webvh/witness/key/delete/0.1` Trust Tasks
  are still served; send them through any Trust Task client.
