# dockward

A Docker socket proxy with name rules. It looks like a Docker daemon on TCP `:2375`, checks each request against a policy of YAML rules, and forwards allowed requests to the real socket. Denied requests get a 403 with `{"message": "denied by rule N (...)"}`, which the docker CLI prints as the error. It is built to let Hermes Agent manage Docker without touching protected containers.

## Setup

`example/compose.yaml` runs Hermes Agent and the proxy, so Hermes can start its own containers from inside its container with limited access. The containers run next to Hermes on the host's Docker, not in a Docker inside Hermes. The file holds the policy inline, which lets Hermes see everything and create, run, change and delete only `testing-*` containers. It can't exec, build, commit, pull or prune.

```sh
cd example
docker compose up -d
```

- Only the proxy mounts `/var/run/docker.sock`.
- The proxy sits on an internal network (`docker-api`) and publishes no ports. There is no TLS or auth, so anything that can reach `:2375` gets the policy's access.
- Hermes is on that network plus the default one, for internet access to its model provider, with `DOCKER_HOST=tcp://dockward:2375`.
- The example uses a named volume for Hermes's data. Swap it for `~/.hermes:/opt/data` to use your existing Hermes config.

To change the policy, edit `compose.yaml`, then run `docker compose up -d`. Compose recreates the proxy because its environment changed. For another client with a different policy, run a second proxy.

The image is a static musl binary on `scratch`. Build it on its own with `docker build -t dockward .`.

### DOCKER_HOST with Hermes

Hermes's docs don't mention `DOCKER_HOST`, but it works as-is. Hermes's image ships the docker CLI, and its terminal tool passes `DOCKER_HOST` through to the commands it runs. Checked with Hermes v0.23.5 by calling its terminal tool inside the container: `docker ps` went through the proxy, and `docker rm deployment-x` came back with the 403 reason. Nothing else was needed.

## Policy

The proxy reads its policy as YAML from the `PROXY_POLICY` env var. It refuses to start when `PROXY_POLICY` is unset, empty or holds a bad policy (unknown field, resource or action, or bad regex).

In a compose file, write the policy as a block under `environment`, as the example does. Compose replaces `$` in env values, so write a `$` in a regex as `$$`. Since regexes already match the whole name, you rarely need one.

With `docker run`, keep the policy in a file and pass it in: `docker run -e PROXY_POLICY="$(cat policy.yaml)" ...`.

The policy is visible in `docker inspect` of the proxy container.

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
- IDs and ID prefixes are looked up first, so rules see the real name and labels. A missing resource is checked against the identifier as written (with `:latest` added for an image without a tag), so you get Docker's normal 404.
- A rule with `name` or `labels` never matches requests without a target, such as list.
- `docker cp` out of a container and `docker export` need `archive-read`. `docker cp` into a container needs `archive-write` and also `archive-read`, because the CLI first checks the destination path.
- `docker exec --privileged` is always denied. Exec start, resize and inspect by exec ID need no rule, because the exec was checked when it was created.
- Prune has no target, so name and label rules don't protect anything from it: allowing container, image, volume or network prune removes every unused one, protected names included.
- Network connect and disconnect are checked on the network and on the container, with the same action. Volume and network create are checked against the name and labels in the request body.
- Swarm, services, nodes, tasks, plugins, secrets, configs, session and grpc are always denied, whatever the rules say. So are volume create with `DriverOpts` and paths with `//`, `/./` or `/../`.
- `_ping` and `version` are always allowed. Endpoints the proxy doesn't map to an action yet are denied.

### Create guard

Container create (`docker create` and `docker run`) is rejected whatever the rules say when it asks for a way out to the host. The 403 names the field. Rejected:

- `Privileged`, `CapAdd`, `Devices`, `DeviceCgroupRules`, `DeviceRequests` (`--gpus`) and `VolumesFrom`, when set
- `PidMode`, `IpcMode`, `NetworkMode`, `UTSMode`, `CgroupnsMode` and `UsernsMode` set to `host` or `container:<x>`, in any case. Joining another container's namespaces gets around exec rules.
- `SecurityOpt` with anything but `no-new-privileges` (also as `no-new-privileges:true` or `=true`). Other options set seccomp or apparmor profiles, `label=disable` and the like.
- `MaskedPaths` or `ReadonlyPaths` set at all (`--security-opt systempaths=unconfined` sends them empty)
- `Mounts` of a type other than `bind`, `volume` or `tmpfs`, and volume mounts with driver options (local options `type=none,o=bind,device=/` are a host bind)
- host bind mounts, from `-v` (`Binds`) or `--mount type=bind` (`Mounts`), whose source is not in `bind_paths`, or that are read-write on a path that is only allowed read-only

Tmpfs mounts and anonymous volumes are always allowed. A named volume, from `-v name:/path` or `--mount type=volume,src=name`, needs volume `create` allowed on that name, since mounting a missing volume creates it. Body keys must use Docker's spelling (`HostConfig`, not `hostconfig`), and a body with a key repeated in another case is rejected, since the daemon reads keys case-insensitively.

```yaml
bind_paths:                    # optional, empty by default: no host binds
  - /srv/hermes(/.*)?          # regex, must match the whole source path. Read-only binds only.
  - path: /srv/scratch(/.*)?   # same, and read-write binds are allowed too
    rw: true
rules: [...]
```

A bind is read-only with `:ro` in `-v` or `readonly` in `--mount`. Bind sources are cleaned (`..`, `.` and repeated `/`) before matching, like the daemon does. The proxy can't see the host filesystem, so it doesn't follow symlinks, but the daemon does. A container that binds a path read-write can create a symlink in it to `/`, and a later bind of that symlink mounts the host root. So `rw: true` on a path is the same as access to the whole host, unless containers can't write to it in practice (for example, it sits on a read-only filesystem).

## Actions

A rule's `actions` list takes verbs and aliases. A policy with an unknown action fails to start.

### Verbs

| Verb | What it covers |
| --- | --- |
| `list` | `docker ps`, `docker image ls`, `docker volume ls`, `docker network ls` |
| `inspect` | `docker inspect` |
| `create` | `docker create` and `docker run` (checked against the `--name` and `--label`s requested), the new name in `docker rename`, the new image name in `docker commit` |
| `start`, `stop`, `restart`, `kill`, `pause`, `unpause` | the matching `docker` commands |
| `delete` | `docker rm`, `docker rmi`, `docker volume rm`, `docker network rm` |
| `rename` | the current name in `docker rename` |
| `update` | `docker update` |
| `exec` | `docker exec` |
| `attach` | `docker attach` |
| `logs` | `docker logs` |
| `stats` | `docker stats` |
| `top` | `docker top` |
| `wait` | `docker wait`, and every `docker run` (it waits for the exit code) |
| `archive-read` | `docker cp` out of a container, `docker export`, and the source container of `docker commit` |
| `archive-write` | `docker cp` into a container |
| `pull`, `push`, `tag`, `build` | the matching image commands |
| `prune` | `docker container prune`, `docker image prune` and so on |
| `connect`, `disconnect` | `docker network connect` and `disconnect` |
| `info`, `events`, `df` | `docker info`, `docker events`, `docker system df` (resource `system`) |

Image rules match tags as Docker shows them (`app:latest`, `ghcr.io/x/app:1`), with `:latest` added when a tag is left out.

- A request on an existing image (inspect, push, the source of `docker tag`) is checked against every tag of that image, and any deny wins. `docker rmi` by ID or digest checks every tag too, but `docker rmi app:latest` only removes that tag, so only that tag is checked.
- New names are checked as written: the pulled name, each `-t` of `docker build`, the new name in `docker tag` (with `tag`), and the new image in `docker commit` (with `create`).
- `docker commit c img` needs `archive-read` on `c`, since it copies the filesystem like `docker export`, and `create` on `img`.
- `docker build --network` is always denied unless it is `default`, `bridge` or `none`. Builds need the legacy builder (`DOCKER_BUILDKIT=0`), because BuildKit uses the session endpoint, which is always denied.
- `docker pull -a` and `docker push -a` are denied: pull or push one tag at a time.

`docker network create` only allows the `bridge` driver (the default). Others such as `macvlan` and `ipvlan` put containers on the host's network.

`docker rename old new` needs `rename` allowed on `old` and `create` allowed on `new`, so a protected container can't be renamed and then deleted, and nothing can be renamed to a protected name.

### Aliases

| Alias | Expands to |
| --- | --- |
| `read` | `list`, `inspect`, `logs`, `stats`, `top`, `archive-read`, `info`, `events`, `df`, `wait` |
| `write` | `create`, `start`, `stop`, `restart`, `kill`, `pause`, `unpause`, `rename`, `update`, `archive-write`, `pull`, `push`, `tag`, `build`, `connect`, `disconnect` |
| `delete` | `delete` |

`exec`, `attach` and `prune` are in no alias, so they must be named in a rule. `exec` and `attach` give a shell or the main process's input. `prune` removes resources without naming them, so name and label rules can't protect anything from it. Note that `docker run` without `-d` attaches to the container, so it needs `attach` as well as `create`, `start` and `wait`.

## Environment variables

| Variable | Default | |
|---|---|---|
| `PROXY_POLICY` | none, required | Policy as YAML |
| `PROXY_LISTEN` | `0.0.0.0:2375` | Listen address |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Real Docker socket |

## Logs

One JSON line per request on stdout, with method, path, resource, action, target (as written), names (what the target resolved to), matched rule and result. Denials are at `"level": "warn"`. Read them with `docker compose logs dockward`.
