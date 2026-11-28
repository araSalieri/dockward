# dockward

## Actions

A rule's `actions` list takes verbs and aliases. A config with an unknown action fails to start.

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
| `archive-read` | `docker cp` out of a container |
| `archive-write` | `docker cp` into a container |
| `commit` | `docker commit` |
| `pull`, `push`, `tag`, `build` | the matching image commands (`build` is checked against its `-t` tag) |
| `prune` | `docker container prune`, `docker image prune` and so on |
| `connect`, `disconnect` | `docker network connect` and `disconnect` |
| `info`, `events`, `df` | `docker info`, `docker events`, `docker system df` (resource `system`) |

`docker rename old new` needs `rename` allowed on `old` and `create` allowed on `new`, so a protected container can't be renamed and then deleted, and nothing can be renamed to a protected name.

### Aliases

| Alias | Expands to |
| --- | --- |
| `read` | `list`, `inspect`, `logs`, `stats`, `top`, `archive-read`, `info`, `events`, `df` |
| `write` | `create`, `start`, `stop`, `restart`, `kill`, `pause`, `unpause`, `rename`, `update`, `archive-write`, `commit`, `pull`, `push`, `tag`, `build`, `connect`, `disconnect` |
| `delete` | `delete` |

`exec`, `attach` and `prune` are in no alias, so they must be named in a rule. `exec` and `attach` give a shell or the main process's input. `prune` removes resources without naming them, so name and label rules can't protect anything from it. Note that `docker run` without `-d` attaches to the container, so it needs `attach` as well as `create` and `start`.
