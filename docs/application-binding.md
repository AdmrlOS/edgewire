# Signed application binding

The issuer-signed application is an authorization boundary, never a routing hint.
The customer SDK accepts only signed schema `v=3`, application
`workload-forward`, standard issuer scope, and named workload services. The
private platform owns rescue schema `v=2` and the separately authorized
`admin-ssh`, `workload-exec`, and `admin-debug` applications. These numeric
schema fields are not product generations.

Customer grants use `edgewire-grant`; rescue grants use the distinct
`admrl-rescue-grant` signing domain. Customer QUIC uses only ALPN `edgewire`;
private rescue uses only `admrl-rescue`. No aliases or compatibility policies
are supported. Both hybrid signature halves, scope, application, schema, device,
SID and targets must verify before dispatch. Never select rescue authority from
an unsigned request or infer it from a target name.

Renewal preserves the verified application and schema. Upgrades and shrink
retain the same session and authorized principal; authorize the complete target
union before minting. A rejected or lost successor must not prevent renewal of
an earlier issuer-signed revision.

Workload forwarding resolves only configured `spec.edgewire.services` through
an active workload lifecycle lease. It must not dial host targets, automatically
rebind to a replacement workload, or treat namespace entry alone as host
isolation. Private admin rescue remains separately authorized and is not a
customer fallback.

This is unreleased source. Production peers and saved signed records remain
untouched. New wire/domain bytes require coordinated issuer, device, CLI and SDK
cutover; old grants and usage signatures cannot be relabelled. Local integration
and race tests are not live rollout approval.
