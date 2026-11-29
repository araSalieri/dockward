# dockward
> [!WARNING]
> This repository is written by AI, except for this text :P. I created it so my Hermes Agent could run Docker containers.
>
> You can contribute to this repository or clone it. I don't mind :D

A Docker socket proxy with rules. It looks like a Docker daemon on `:2375`, checks each request against your policy, and passes allowed requests to the real Docker socket. Denied requests get a 403 that the docker CLI prints, for example `denied: no rule allows container delete on deployment-api`.

It was built so Hermes Agent can run its own containers on the host's Docker without touching yours.

## Quick start

```sh
cd example
docker compose up -d
```

`example/compose.yaml` runs Hermes and the proxy. Hermes can see everything but can only change `testing-*` containers.

The three things that make it safe:

- Only the proxy mounts `/var/run/docker.sock`.
- The proxy has no auth, so it sits on an internal network that only Hermes joins, and publishes no ports. Anything that can reach `:2375` gets the policy's access.
- Hermes uses `DOCKER_HOST=tcp://dockward:2375`. Hermes's docker CLI picks it up with no other setup.

The image is `ghcr.io/arasalieri/dockward`, a static binary on `scratch`.

## Policy

The policy is YAML in the `PROXY_POLICY` env var:

```yaml
rules:
  - resource: container        # container, image, volume, network or system
    actions: [list]            # see Actions below
    effect: allow              # allow or deny
  - resource: container
    actions: [create, start, stop, delete, logs, wait, attach]
    name: testing-.*           # optional regex, must match the whole name
    labels:                    # optional, every key must exist and its value match the regex
      owner: .+
    effect: allow
```

- Anything no rule allows is denied. A matching deny beats any allow.
- `name` must match the whole name, so `testing-.*` doesn't match `my-testing-x`.
- A rule with `name` or `labels` never matches a request without a target, such as `docker ps`. Allow `list` in its own rule without a name.
- IDs and ID prefixes are looked up first, so `docker rm 3f2a` is checked against the real name and labels.
- The proxy refuses to start if `PROXY_POLICY` is missing, empty or invalid.

To change the policy, edit `compose.yaml` and run `docker compose up -d`. Compose recreates the proxy because its environment changed. `docker compose restart` keeps the old policy.

In a compose file, write a `$` in a regex as `$$`, because compose replaces `$`. With plain docker, use `docker run -e PROXY_POLICY="$(cat policy.yaml)" ...`.

The policy shows in `docker inspect` of the proxy container. For another client with a different policy, run a second proxy.

## Always blocked

Whatever the rules say:

- Container create with a way out to the host: privileged mode, added capabilities, devices or GPUs, `--volumes-from`, host or another container's namespaces (pid, ipc, network, uts, cgroup, userns), security options other than `no-new-privileges`, `systempaths=unconfined`, mount types other than bind, volume and tmpfs, volume driver options, and host binds outside `bind_paths`. The 403 names the field.
- `docker exec --privileged`.
- Swarm, services, nodes, tasks, plugins, secrets, configs, BuildKit sessions and grpc.
- `docker volume create` with driver options, network drivers other than `bridge`, and `docker build --network` other than `default`, `bridge` or `none`.
- Endpoints the proxy doesn't know yet.

`_ping` and `version` are always allowed.

## Host binds

Host bind mounts are denied unless their source path is in `bind_paths`:

```yaml
bind_paths:
  - /srv/hermes(/.*)?          # read-only binds only
  - path: /srv/scratch(/.*)?   # read-write binds too
    rw: true
rules: [...]
```

A bind is read-only with `:ro` in `-v` or `readonly` in `--mount`. Paths are cleaned (`..`, `.`, repeated `/`) before matching.

`rw: true` is the same as giving away the whole host. A container can write a symlink to `/` into that path, and a later bind of the symlink mounts the host root. The proxy can't see the host filesystem to stop this.

Tmpfs and anonymous volumes are always allowed. A named volume needs volume `create` on its name, since mounting a missing volume creates it.

## Actions

| Action | Covers |
| --- | --- |
| `list` | `docker ps`, `image ls`, `volume ls`, `network ls` |
| `inspect` | `docker inspect` |
| `create` | `docker create` and `run` (checked against `--name` and `--label`), the new name in `rename`, the new image in `commit` |
| `start`, `stop`, `restart`, `kill`, `pause`, `unpause` | the matching commands |
| `delete` | `docker rm`, `rmi`, `volume rm`, `network rm` |
| `rename` | the current name in `docker rename` |
| `update` | `docker update` |
| `exec` | `docker exec` |
| `attach` | `docker attach`, and `docker run` without `-d` |
| `logs`, `stats`, `top` | the matching commands |
| `wait` | `docker wait`, and every `docker run` |
| `archive-read` | `docker cp` out, `docker export`, the source of `commit` |
| `archive-write` | `docker cp` in (also needs `archive-read`) |
| `pull`, `push`, `tag`, `build` | the matching image commands |
| `prune` | `docker container prune`, `image prune` and so on |
| `connect`, `disconnect` | `docker network connect` and `disconnect` (checked on the network and the container) |
| `info`, `events`, `df` | `docker info`, `events`, `system df` (resource `system`) |

Aliases: `read` is `list, inspect, logs, stats, top, archive-read, info, events, df, wait`. `write` is `create, start, stop, restart, kill, pause, unpause, rename, update, archive-write, pull, push, tag, build, connect, disconnect`. `exec`, `attach` and `prune` are in no alias, so name them yourself.

Things to know:

- `docker run` needs `create`, `start` and `wait`, plus `attach` without `-d`.
- `docker rename old new` needs `rename` on `old` and `create` on `new`, checked by name only. So a protected container can't be renamed and then deleted.
- Prune has no target, so names and labels can't protect anything from it. Allowing prune removes every unused resource of that type.
- Image rules match tags as Docker shows them (`app:latest`, `ghcr.io/x/app:1`). A request on an existing image checks every tag of it, but `docker rmi app:latest` checks only that tag.
- `docker build` needs `DOCKER_BUILDKIT=0`, since BuildKit is blocked. `pull -a` and `push -a` are denied.

## Environment variables

| Variable | Default | |
|---|---|---|
| `PROXY_POLICY` | required | Policy as YAML |
| `PROXY_LISTEN` | `0.0.0.0:2375` | Listen address |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Real Docker socket |

## Logs

One JSON line per request on stdout, with the action, target, matched rule and result. Denials are at `"level": "warn"`. Read them with `docker logs dockward`.
