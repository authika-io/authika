# Kubernetes (#277, #278, #279)

The Helm chart and the operator run the server in evaluation clusters. The
server still offers health endpoints only and no image is published. Do not
use either for production identities.

## Helm chart

Build an image, make it available to the cluster and create a Secret with the
[database URL](configuration.md). The chart accepts only the name of that
Secret, so the URL never enters the release history.

```sh
docker build -t REGISTRY/authika-server:dev .
helm install authika deploy/helm/authika \
  --set image.repository=REGISTRY/authika-server --set image.tag=dev \
  --set database.existingSecret=authika-db --set database.caConfigMap=authika-ca
```

- Pods run without root, capabilities, a writable root filesystem or a service
  account token. A network policy allows DNS and the database port out, and
  only the HTTP port in. Set `networkPolicy.ingressFrom` to your ingress. Your
  network plugin must enforce policies.
- Upgrades start a new pod before stopping an old one. If the new version does
  not become ready, the old one keeps serving. Use `helm rollback`.
- Apply [migrations](migrations.md) before the upgrade. The chart does not run them.
- Rendering fails for the tag `latest`, for unknown settings and when a rollout
  could open more connections than `database.connectionBudget`.

## Scheduled retention

The chart can delete expired sessions and accounts every hour. This is off by
default, because deletion is permanent. First follow the
[operator steps](privacy.md#scheduled-retention) and store the URL of the
retention login in its own Secret.

```sh
helm upgrade authika deploy/helm/authika --reset-then-reuse-values \
  --set retention.enabled=true --set retention.existingSecret=authika-retention
```

- Rendering fails without that Secret or when it is the same as the server's.
- Runs never overlap. A run stops after `retention.deadlineSeconds` and the next
  one continues.
- The job fails if any assigned realm fails. Alert on failed jobs and when no
  job has succeeded for two hours.
- The job's pods accept no connections. The operator does not create this job.

Start a run by hand with
`kubectl create job retention-now --from=cronjob/authika-retention`.

## Autoscaling

Set `autoscaling.enabled=true`. This needs a metrics API such as metrics-server.

| Setting | Default | Reason |
|---|---|---|
| Signal | 70% of the CPU request | Rises with work and falls when requests only wait |
| Bounds | 2 to 4 replicas | Upper bound follows from the connection budget |
| Scale up | 2 pods per 30 seconds | Quick, but bounded |
| Scale down | 1 pod per minute after 5 quiet minutes | Avoids flapping |

Do not scale on latency or refused requests. Both rise when PostgreSQL is full,
and more pods would then add connections to a full database. The CPU signal
does not have this effect.

On 2026-12-27, with shortened windows, a kind cluster went from 2 to 4 replicas
in 29 seconds under load and stayed at the bound at 22 times the target load.
After the load ended it waited, then removed one pod at a time. With all
database connections taken, readiness failed, no pod was added or restarted,
and service returned with the connections.

## Operator

The operator keeps the same objects in line with an `AuthikaServer` resource.
It is a separate Cargo project, so its dependencies never reach the server.

```sh
docker build -t REGISTRY/authika-operator:dev deploy/operator
kubectl apply -f deploy/operator/crd.json
kubectl -n authika apply -f deploy/operator/install.yaml
```

Set the image in `install.yaml` first. Then apply a server.

```yaml
apiVersion: authika.io/v1alpha1
kind: AuthikaServer
metadata: {name: demo}
spec:
  image: REGISTRY/authika-server:dev
  replicas: 2
  database:
    urlSecret: {name: authika-db, key: url}
    caConfigMap: {name: authika-ca, key: ca.pem}
```

- **Drift:** changed or deleted objects are restored at once. Fields that the
  operator does not set, such as an extra annotation, stay.
- **Conflicts:** an existing object with the same name is never taken over. The
  status shows `ForeignObject` until you remove or rename it.
- **Deletion:** a deleted server keeps running with the condition
  `DeletionBlocked` until you confirm with its UID. This also holds up the
  deletion of the whole namespace. The operator must be running to finish.

```sh
kubectl annotate authikaserver demo \
  authika.io/confirm-deletion=$(kubectl get authikaserver demo -o jsonpath='{.metadata.uid}')
```

The operator manages one namespace, cannot read Secrets and cannot delete
objects itself. Whoever may create an `AuthikaServer` can start a pod that uses
any Secret of that namespace. Grant that right like the right to create pods.

## Verification

Both suites need a local [kind](https://kind.sigs.k8s.io) cluster and refuse
other contexts. `tests/kube.py` lists the images to load.

```sh
python3 -B tests/helm.py Render
export AUTHIKA_KIND_CONTEXT=kind-authika
python3 -B tests/helm.py Install
python3 -B tests/autoscaling.py
python3 -B tests/kube_operator.py
```

## Risks and release blockers

- No published, signed image exists for the server or the operator.
- The operator does not autoscale, run migrations or back up data.
- Removing the CRD deletes all servers in the cluster. Restrict that right.
- Tests ran on a single-node cluster, so spreading over nodes and node loss are
  unverified.
- The operator's dependencies, its permissions and the network policy need
  human review.
