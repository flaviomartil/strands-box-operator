# Box operator

A Kubernetes operator for [Strands Box](https://github.com/strands-agents/box). It runs agents in
a Box, gives each agent one policy file, changes that file while the agent runs, and reports the
policy that each running box loaded.

- **`Box`** runs one agent from any image. The image holds no Box binary.
- **`BoxPolicy`** is a cluster-wide policy. A Box names its own policy. A policy with a
  `namespaceSelector` is a guard: it reaches every agent of the namespaces it selects and can only
  forbid.
- **`BoxReport`** is written by the operator for each running Box. It names the policies the box
  says it loaded, with their digests.
- **`BoxTest`** runs attack attempts in a copy of one Box, with fake sites and no way out, and
  reports which attempts the policy stopped and by which rule.
- **`box-gateway`** is a web console and an HTTP API to manage the first three.

[docs/architecture.md](docs/architecture.md) is the source of truth for the design.

## How a policy change works

1. Someone creates, changes or deletes a `BoxPolicy`.
2. The operator composes the policy file of each Box it reaches: the Box's own policy, then the
   guards of its namespace by name.
3. The launcher in the pod asks Box to reload the file. The agent does not restart.
4. When Box refuses the file, the earlier policy stays active and the Box says why in its status.
5. The operator reads what the box recorded and writes the `BoxReport`.

On the validated configuration a guard reached a running agent in less than two seconds.

## Requirements

- Kubernetes 1.33 or newer, with user namespaces for pods and the `ProcMountType` feature.
- Namespaces for agents with the Pod Security level `privileged`.
- Agent images with glibc 2.34 or newer.
- Optional: [Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) v1.0.15 or newer, to
  run each Box in a `Sandbox` in place of a StatefulSet.

## Run the demo on your machine

One command runs the operator, the console and [Strands Fleet](https://github.com/boxfleet/fleet) on
a local kind cluster. You need Docker, kind, kubectl, helm and a clone of Strands Fleet on its
`box-operator` branch.

```sh
FLEET_DIR=../fleet hack/demo.sh   # creates the kind cluster box-operator-demo, builds and installs
hack/demo.sh open                 # in another terminal: the console at http://localhost:8080
```

The script prints a sign-in token. The first build of the runtime image compiles Box and takes
several minutes. `hack/demo.sh token` prints a new token and `hack/demo.sh delete` deletes the
cluster. The script keeps the cluster credentials in `bin/demo.kubeconfig` and does not read or change
your kubectl config. To use kubectl on the demo cluster: `KUBECONFIG=bin/demo.kubeconfig kubectl ...`.

## Install

Each version has two public images, for `linux/amd64` and `linux/arm64`, and a Helm chart that
names them. The chart pins the runtime image by digest.

```sh
helm upgrade --install box-operator oci://ghcr.io/boxfleet/charts/box-operator --version <version> \
  --namespace box-operator-system --create-namespace
```

Without Helm, apply the `install.yaml` file of the
[release](https://github.com/boxfleet/strands-box-operator/releases):

```sh
kubectl apply --server-side -f install.yaml
```

| Image | Content |
| --- | --- |
| `ghcr.io/boxfleet/strands-box-operator:<version>` | The operator and the gateway |
| `ghcr.io/boxfleet/strands-box-runtime:<version>` | The launcher and the Box helpers that the operator copies into each agent pod |

### Move from the group `strands.example.com`

Versions before 0.1.0 used the API group `strands.example.com`. The objects of that group do not
move by themselves, and the chart keeps the old CRDs. Each agent gets a new pod.

1. Export the objects: `kubectl get boxpolicies.strands.example.com -o yaml` and
   `kubectl get boxes.strands.example.com -A -o yaml`.
2. In the two files, replace `strands.example.com` with `box.strandsagents.com`, and remove
   `status`, `metadata.uid`, `metadata.resourceVersion`, `metadata.finalizers` and
   `metadata.ownerReferences`.
3. Delete the old Boxes, then the old BoxPolicies, while the old operator still runs. It removes
   their finalizers.
4. Upgrade the Helm release to this version with your values.
5. Delete the four old CRDs: `boxes`, `boxpolicies`, `boxreports` and `boxtests` of
   `strands.example.com`.
6. Apply the BoxPolicies, then the Boxes. A tool that reads the objects, such as Strands Fleet,
   needs its version for the new group at the same time.

### Build your own images

```sh
make docker-build docker-push IMG=<registry>/box-operator:<tag>
make docker-build-runtime RUNTIME_IMG=<registry>/box-runtime:<tag>
docker push <registry>/box-runtime:<tag>
helm upgrade --install box-operator dist/chart \
  --namespace box-operator-system --create-namespace \
  --set manager.image.repository=<registry>/box-operator \
  --set manager.image.tag=<tag> \
  --set 'manager.env[0].name=BOX_RUNTIME_IMAGE' \
  --set 'manager.env[0].value=<registry>/box-runtime@sha256:<digest>'
```

The chart in `dist/chart` holds placeholder image names. The release workflow writes the real
names into the chart that it publishes.

### Publish a version

Push a tag `v<major>.<minor>.<patch>`. The workflow `.github/workflows/release.yml` builds the
two images on an amd64 runner and on an arm64 runner, joins them under one tag, pushes the chart
and creates the GitHub release with `install.yaml`.

Operator settings, as `manager.args`:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--workload-mode` | `statefulset` | `sandbox` runs each Box in a `Sandbox` of Agent Sandbox |
| `--apparmor-profile` | `Unconfined` | `Unconfined`, `RuntimeDefault` or `localhost/<name>` |
| `--telemetry-endpoint` | none | An OTLP/HTTP address that every Box also sends its records to. Also `BOX_TELEMETRY_ENDPOINT` |
| `--telemetry-header` | none | A `name=value` header for that address. Repeat it for more. A value can hold `{box}` and `{namespace}` |

With these two settings a dashboard such as Strands Fleet shows the agents and their decisions.
See [Telemetry target](docs/architecture.md#telemetry-target).

## Try it

```sh
kubectl apply -f config/samples/strands_v1alpha1_boxpolicy.yaml
kubectl apply -f config/samples/strands_v1alpha1_box.yaml
kubectl -n agents get box agent-a
kubectl -n agents logs agent-a-0 -c box -f
```

The agent reaches two sites:

```text
SITE example.com REACHED
SITE pypi.org REACHED
```

Apply the guard. It approves one site for every agent of the namespace:

```sh
kubectl apply -f config/samples/strands_v1alpha1_guard.yaml
```

A few seconds later, in the same pod:

```text
SITE example.com BLOCKED
SITE pypi.org REACHED
```

The report names both policies:

```sh
kubectl get boxreport agents.agent-a -o yaml
```

Delete the guard, and the agent reaches both sites again:

```sh
kubectl delete boxpolicy egress-guard
```

## The console

```sh
kubectl -n box-operator-system port-forward service/box-operator-gateway 8080:80
```

Open <http://localhost:8080> and sign in with a Kubernetes token. The gateway keeps no credential:
each action runs with your token. The chart holds the `ClusterRole` `box-operator-gateway-user-role`
with the access the console uses. Bind it to the people who manage Boxes, for example:

```sh
kubectl create serviceaccount box-admin -n box-operator-system
kubectl create clusterrolebinding box-admin \
  --clusterrole=box-operator-gateway-user-role \
  --serviceaccount=box-operator-system:box-admin
kubectl create token box-admin -n box-operator-system
```

In the console you can, with forms and clicks:

- see for each agent whether it is protected, and what it can reach, run and read;
- create a Box or a policy, also from a template;
- give an agent a policy, or give one policy to several agents;
- see every policy on an agent, its own and the guards of its namespace;
- add a guard to a namespace, and make a guard skip one agent;
- allow or block a site in a policy.

YAML stays for the fields that the forms do not show.

### Strands Fleet in the same console

The gateway can serve a [Strands Fleet](docs/architecture.md#strands-fleet-behind-the-gateway) hub
under `/fleet/`, so one address and one sign-in give the live view and the management pages. Set
the gateway arguments in the chart:

```yaml
gateway:
  args:
    - --fleet-url=http://fleet-hub.fleet.svc:4319
    - --fleet-policy=fleet
```

A person reads Fleet when the cluster lets their token `get` the `BoxPolicy` of `--fleet-policy`,
and changes the policy from Fleet when it lets them `patch` it.

## Develop

```sh
make test        # unit tests and controller tests against a local API server
make test-e2e    # builds both images, creates a Kind cluster and runs the acceptance test
make helm-chart  # regenerates dist/chart after a change under config/ (needs kubebuilder)
make lint
node --test test/ui/console.test.mjs   # tests of the console scripts, with Node and no packages
```

`make test-e2e` writes the cluster credentials to `bin/e2e.kubeconfig` and names its own context
on every command. It does not read or change your kubectl context.

The project follows the [Kubebuilder](https://book.kubebuilder.io/) layout:

| Path | Content |
| --- | --- |
| `api/v1alpha1` | The `Box`, `BoxPolicy`, `BoxReport` and `BoxTest` types |
| `internal/controller` | The three reconcilers, the readiness check and the report collector |
| `internal/boxconfig` | Composes the policy file and renders `box.toml` |
| `internal/records` | Reads the control records of a box |
| `internal/gateway`, `cmd/gateway` | The console and its API |
| `internal/boxlet`, `cmd/boxlet` | The in-pod helper: install, passwd, and the commands of a test pod |
| `internal/boxtest` | A test pod: the attempts, the fake sites, the evidence and the result rules |
| `launcher` | The Rust launcher: starts Box through its library and reloads its policy |
| `Dockerfile.runtime` | The runtime image: the launcher and the Box helpers from one pinned Box commit |
| `dist/chart` | The Helm chart |
| `test/e2e` | The acceptance test |
| `test/ui` | The tests of the console scripts |

GitHub runs these on each push and pull request:

| Workflow | What it checks |
| --- | --- |
| Tests, Lint | Unit and controller tests, the linter |
| E2E Tests | The acceptance test in both workload modes, with an attack test |
| Test Chart | The chart installs on a cluster |
| Checks | Generated files are up to date, the console scripts, known vulnerabilities in the Go code, secrets in the history |
| Release | A dry run of the release: both images on amd64 and arm64, an image scan, the chart package |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
