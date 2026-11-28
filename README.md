# dockward

A Docker socket proxy with name rules. It looks like a Docker daemon on TCP `:2375`, checks each request against rules in a YAML file, and forwards allowed requests to the real socket. Denied requests get a 403 with `{"message": "denied by rule N (...)"}`, which the docker CLI prints as the error. It is built to let Hermes Agent manage Docker without touching protected containers.

## Setup

`example/` holds a compose file with Hermes Agent and the proxy, and a policy that allows CRUD on everything except `deployment-*` containers.

```sh
cd example
docker compose up -d
```

- Only the proxy mounts `/var/run/docker.sock`.
- The proxy sits on an internal network (`docker-api`) and publishes no ports. There is no TLS or auth, so anything that can reach `:2375` gets the policy's access.
- Hermes is on that network plus the default one, for internet access to its model provider, with `DOCKER_HOST=tcp://dockward:2375`.
- The example uses a named volume for Hermes's data. Swap it for `~/.hermes:/opt/data` to use your existing Hermes config.

To change the policy, edit `config.yaml` and restart the proxy. For another client with a different policy, run a second proxy.

The image is a static musl binary on `scratch`. Build it on its own with `docker build -t dockward .`.

### DOCKER_HOST with Hermes

Hermes's docs don't mention `DOCKER_HOST`, but it works as-is. Hermes's image ships the docker CLI, and its terminal tool passes `DOCKER_HOST` through to the commands it runs. Checked with Hermes v0.23.5 by calling its terminal tool inside the container: `docker ps` went through the proxy, and `docker rm deployment-x` came back with the 403 reason. Nothing else was needed.

## Config

The proxy reads `/config.yaml`. It refuses to start on a bad config (unknown field, resource or action, or bad regex).

```yaml
rules:
  - resource: container        # container, image, volume, network or system
    actions: [delete, exec]    # one or more actions
    name: deployment-.*        # optional regex, must match the whole name
    labels:                    # optional, every key must exist and its value match the regex
      env: prod
    effect: deny               # allow or deny
```

- A request that no rule allows is denied. A matching deny beats any allow.
- `name` is matched against the whole name, so `deployment-.*` doesn't match `my-deployment-x`. The leading `/` Docker adds to container names is ignored. A rule without `name` matches any name.
- Label keys match exactly, values are whole-match regexes like `name`.
- IDs and ID prefixes are looked up first, so rules see the real name and labels. A missing resource is checked against the identifier as written, so you get Docker's normal 404.
- A rule with `name` or `labels` never matches requests without a target, such as list.
- Prune has no target, so name and label rules don't protect anything from it: allowing volume or network prune removes every unused one, protected names included.
- Network connect and disconnect are checked on the network and on the container, with the same action. Volume and network create are checked against the name and labels in the request body.
- Swarm, services, nodes, tasks, plugins, secrets, configs, session and grpc are always denied, whatever the rules say. So are volume create with `DriverOpts` and paths with `//`, `/./` or `/../`.
- `_ping` and `version` are always allowed. Endpoints the proxy doesn't map to an action yet are denied.

Actions: `list`, `inspect`, `create`, `start`, `stop`, `restart`, `kill`, `pause`, `unpause`, `delete`, `rename`, `update`, `exec`, `attach`, `logs`, `stats`, `top`, `archive-read`, `archive-write`, `commit`, `pull`, `push`, `tag`, `build`, `prune`, `connect`, `disconnect`, `info`, `events`, `df`.

## Environment variables

| Variable | Default | |
|---|---|---|
| `PROXY_CONFIG` | `/config.yaml` | Policy file |
| `PROXY_LISTEN` | `0.0.0.0:2375` | Listen address |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Real Docker socket |

## Logs

One JSON line per request on stdout, with method, path, resource, action, target, matched rule and result. Denials are at `"level": "warn"`. Read them with `docker compose logs dockward`.
