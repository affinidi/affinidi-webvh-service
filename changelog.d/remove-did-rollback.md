### Breaking — a DID can no longer be rolled back; publish the earlier contents as a new version

- The control plane no longer serves `did-management/did/rollback/0.1`, and the
  console no longer has the **Roll Back Last Entry** button. A client that still
  sends the task is refused with `unsupportedType`, and the message says what to
  do instead. Nothing is changed.
- The history of a `did:webvh` DID only grows. After a rollback and a new
  publication, two different versions carried the same number. Separate hosting
  servers then refused every later version, and witnesses refused to sign.
- To undo a change, publish the earlier document as a new version. See
  [Going back to earlier contents of a DID](https://github.com/affinidi/affinidi-webvh-service/blob/main/docs/sending-trust-tasks.md#going-back-to-earlier-contents-of-a-did).
