# Telemetry

## When you need this

**Situation:** On Monday three people in an online shop tell Kate, the platform engineer, that signing in to the control plane is slow. After that, every page opens at once.

**Problem:** Nothing failed, so there's no error to look for. Kate can't tell which request is slow, or if it's slow for everyone.

**Solution:** With one variable set, each role sends how long every request took, by route and without a name or an email.

**Steps:**

1. [Turn telemetry on](#turn-it-on) and import the [dashboards](#dashboards).
2. Compare the routes on the latency panel of `ipso-api`. A sign-in ends in `/auth/callback/{provider}`.
3. Follow a dot on that line to the trace of one slow request.
4. Search the [logs](#logs) for its `trace_id`. Calls to other services have [no span of their own](#not-covered).

## What telemetry is

`ipso-server` can send OpenTelemetry traces and metrics over OTLP/HTTP. It sends nothing until an operator sets one variable, so an install that is not told where to send telemetry sends none.

## Turn it on

Set `OTEL_EXPORTER_OTLP_ENDPOINT` on the process, for example `http://otel-collector:4318`. The four long-running roles read it: `--role=api`, `--role=worker`, `webhooks` and `runtasks`. A one-shot command (`migrate`, `tenant`, `probe`, `audit-log`) sends nothing. `OTEL_SDK_DISABLED=true` keeps telemetry off even when the endpoint is set.

The standard variables of the SDK work as usual: `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT` and the certificate variables, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER` and its argument, `OTEL_BSP_*`, and `OTEL_METRIC_EXPORT_INTERVAL` (60 seconds by default). Only OTLP over HTTP with protobuf is built in. A process that is told `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`, any `OTEL_TRACES_EXPORTER` or `OTEL_METRICS_EXPORTER` other than `otlp`, an endpoint that is not an http or https URL, or a header list that is not `name=value` pairs with percent-encoded values, refuses to start and says which variable, never its value. The logger of the SDK, which prints the input that failed to parse, is replaced by one that says one fixed line a minute, so a token in a header cannot reach a log.

The Helm chart has one value for it, `telemetry.endpoint`, which goes to the api and the worker. When the receiver is a Collector in the cluster, `telemetry.namespace` and `telemetry.port` open the egress of both pods to that namespace and port. For a public receiver use https on port 443: the policy of the api opens no other public port, and the policy of the worker opens 80 as well. The chart holds no header and no secret: the Collector authenticates to its backend. The webhooks and run task services are not in the chart.

A failing export is logged once a minute, without the endpoint, and never stops a request or a job.

## What is sent

Each role is one service: `ipso-api`, `ipso-worker`, `ipso-webhooks` and `ipso-runtasks`, in the namespace `ipso`, with its version. The resource has no host name, no process owner and no command line.

| Signal | Name | Meaning |
| --- | --- | --- |
| Metric | `http.server.request.duration` (s) | One point for each request, except `/healthz` |
| Metric | `ipso.job.duration` (s) | From the moment a job was due to its end, so the wait in a queue counts. With kind `check` it is the time from a delivery to its check result |
| Metric | `mcp.server.operation.duration` (s) | One point for each MCP operation that reaches the server |
| Span | `METHOD route` | One for each request. Every request starts a trace of its own |
| Span | `job kind` | One for each River job, webhook job and run task job |
| Span | `tools/call tool` | One for each MCP operation |

Prometheus names the metrics `http_server_request_duration_seconds`, `ipso_job_duration_seconds` and `mcp_server_operation_duration_seconds`, each with `_bucket`, `_count` and `_sum`. Bucket boundaries include 0.4 s, 0.5 s, 60 s and 300 s. Exemplars are on, so a point of a histogram can name the trace it came from.

## The attributes

A span or a metric point carries these keys and no others.

| Key | Values |
| --- | --- |
| `http.request.method` | A standard method, or `_OTHER` |
| `http.route` | The pattern the mux matched, such as `/v1/decisions/{ref}`. Never the path |
| `http.response.status_code` | The status |
| `error.type` | The status for a 5xx, `panic`, or `rpc_error` |
| `ipso.tenant.id` | The tenant. On every point of a role that has one, and on each webhook delivery once its installation is mapped. `runtasks` has none |
| `ipso.job.kind` | A constant of the code: `check`, `merged_pr`, `advisory_pr`, `runtask`, or a River job kind |
| `ipso.job.outcome` | `ok`, `error`, `timeout`, `canceled` or `panic` |
| `mcp.method.name` | A method of the MCP server, or `_OTHER` |
| `gen_ai.tool.name` | One of the four tools of the MCP server, and only on `tools/call` |

## What is never sent

Telemetry never holds a path, a query string, a header, a client address, a user agent, a request or response body, the text of an error, a name, a login, an email, a repository, a token or a person of any kind. The tenant id is the only identifier. No dimension names a person.

The code that records a point passes bounded values, and two more layers hold if a later change records something else. A metric view keeps only the keys above. The exporters drop every other span attribute, every span event and link, the text of a span status, and the attributes of an exemplar. A `traceparent` header from a caller is ignored, and nothing is propagated to GitHub, a model provider or HCP Terraform.

`ci / telemetry` sends a request with an email in its path, a name in its query, a user agent and a bearer token, and fails when any of them reaches a series, an exemplar or a trace. It uploads the series and the spans it read as the artifact `telemetry-sample`, which is what a person reads when reviewing a release for personal data.

## Logs

Logs stay JSON on stderr, as before. A line written with the context of a request or a job also carries `trace_id` and `span_id`, so a log and its trace can be joined. Collect them with the log agent of the platform or the filelog receiver of the Collector. They are not sent over OTLP.

## Dashboards

`deploy/telemetry/dashboards` has one Grafana dashboard for each role: `ipso-api`, `ipso-worker`, `ipso-webhooks` and `ipso-runtasks`. A fifth one, `ipso-slo`, shows the [objectives](#objectives-and-alerts). Import them into any Grafana that reads the metrics. Each has a data source variable. The dashboards of the api, the worker and the webhooks service also have a tenant variable. The dashboards of the roles select a role by the `job` label, `ipso/ipso-api` and so on, which is how Prometheus names a service from its namespace and its name.

The panels show the rate, the errors and the p50, p95 and p99 latency by route, status, job kind and outcome. The API and webhook dashboards also show the share of responses without a server error, the p95 latency of `decisions.applicable` and the share of check results delivered within 60 seconds.

A dot on a latency panel is an exemplar. To follow it to the trace, set `exemplarTraceIdDestinations` of the Prometheus data source to the Tempo data source.

## Objectives and alerts

`deploy/telemetry/rules/ipso-slo.yaml` holds four service level objectives and the alerts on them, as Prometheus rules. An objective is a share of events that has to be good over 30 days. The rest is the error budget: with an objective of 99.5%, one event in 200 may be bad.

| Objective | Target | A bad event |
| --- | --- | --- |
| `api-availability` | 99.5% | An answer of the api with a 5xx status. `/healthz` is not counted |
| `check-completion` | 99% | A check with no successful result within 60 seconds of its delivery, or a delivery that the webhooks service refuses with a 5xx |
| `mcp-latency` | 95% | A call of `decisions.applicable` answered in more than 400 ms, so the objective is a p95 under 400 ms. A call that ends in a JSON-RPC error is not counted |
| `notification-delivery` | 99% | An attempt to send the hourly chat digest that fails, or ends more than 5 minutes after the digest was due |

These are the targets of ipso for its own service. To use another one on your install, change its `ipso_slo:budget:ratio` in the file: the alerts and the dashboard read it from there.

### Load the rules

1. Copy `ipso-slo.yaml` to your Prometheus and name it under `rule_files`. Mimir and other systems that take Prometheus rule files load the same file.
2. Import the dashboard `ipso-slo`.
3. In Alertmanager, send the alerts with `severity: page` to whoever is on call, and those with `severity: ticket` to your issue tracker. The file configures no receiver.

Prometheus keeps 15 days of data by default. The alerts need 3 days, and the 30-day panels of the dashboard need `--storage.tsdb.retention.time=30d` or more.

### When an alert fires

An alert on a budget needs two windows over the same limit: the long one shows that the loss is real, and the short one that it still goes on. So it ends soon after the problem does. Its `slo` label names the objective.

| Alert | Severity | Fires when |
| --- | --- | --- |
| `IpsoErrorBudgetBurn1h` | `page` | The last hour spent the budget 14.4 times too fast, with 10 or more bad events |
| `IpsoErrorBudgetBurn6h` | `page` | The last 6 hours spent it 6 times too fast, with 10 or more bad events |
| `IpsoErrorBudgetBurn1d` | `ticket` | The last day spent it 3 times too fast, with 3 or more bad events |
| `IpsoErrorBudgetBurn3d` | `ticket` | The last 3 days spent it faster than the objective allows, with 3 or more bad events |
| `IpsoTelemetryMissing` | `ticket` | A role that sent telemetry in the last day has sent none for 15 minutes |

Only `api-availability` and `check-completion` page. Start with the objective in the label:

- **`api-availability`:** on the dashboard `ipso-api`, find the route and the status of the errors, then search the [logs](#logs) for that time.
- **`check-completion`:** on `ipso-webhooks`, look at the outcome of the `check` jobs. Many with `timeout` or a long duration point to GitHub or to a full queue. A 503 on `/webhooks/github` means that a delivery was refused, and GitHub can redeliver it.
- **`mcp-latency`:** on `ipso-api`, compare the latency of `decisions.applicable` with that of the other routes. If all are slow, look at the database.
- **`notification-delivery`:** on `ipso-worker`, look at the `chat_digests` jobs, then at the log of the worker. A chat service that refuses the message fails the job. What was not sent stays for the next run.

For `IpsoTelemetryMissing`, check that the process runs and that it reaches the collector. A role that restarted and has had no work since sends nothing either.

### What the objectives do not see

- A process that is down sends no bad event, so an outage of the whole api spends no budget. Watch `/healthz` from outside as well.
- The objectives add up all tenants. To look at one tenant, use the dashboard of the role.
- A notice waits for the next hourly digest, and that wait is not counted. A failed attempt counts as bad even if a later one sends the digest, and the later one is timed from the moment it was scheduled for. An install that sends no chat digests runs the job with nothing to do, and it counts as good.
- A tool that fails over MCP answers with HTTP 200 and `isError`. Its time counts for `mcp-latency`, and no objective counts it as a failure.
- The first failure after a restart can be missed, because Prometheus needs an earlier value to see an increase.

## Try it on a laptop

```sh
cp .env.example .env
docker compose -f compose.yaml -f deploy/telemetry/compose.yaml up --build
```

The overlay adds one container with a Collector, Prometheus, Tempo, Loki and Grafana, and points the api and the worker at it with a metric interval of 5 seconds. Grafana is at `http://127.0.0.1:3000`, user `admin`, password `admin`, and the dashboards are in the folder `ipso`. Every port is on the loopback address and the data is in memory. The overlay is a tool for development and for the test below: it is not in the chart or in the air-gapped bundle.

## Tests

`go test ./...` checks that every dashboard query uses only metrics the code sends and labels from the list above, and that no label could name a person. It checks the same of the rules, and that they hold the targets in the table above. `promtool test rules` runs `deploy/telemetry/rules/ipso-slo.test.yaml`, which says for a healthy service and for each kind of failure which alerts fire. With the overlay running, this runs the whole path:

```sh
set -a; . ./.env.example; set +a
IPSO_TELEMETRY_STACK=1 go test -tags telemetry -count=1 -v ./deploy/telemetry
```

It reads the series of the api and the worker of the stack from Prometheus, an exemplar of each role and its trace from Tempo, and the dashboards from Grafana, runs every query of every panel, and checks that Prometheus evaluates every rule. The stack runs no webhooks service and no run task service, so the test sends their telemetry through the same package. Without `IPSO_TELEMETRY_STACK` it does that for all four roles.

## Not covered

There are no spans for database calls or for calls to GitHub, a model or HCP Terraform. The job of a run task starts a trace of its own, because the receiver does not hand the request to the queue. The data plane gateway of the enterprise build is not instrumented.
