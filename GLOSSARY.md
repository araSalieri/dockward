# dockward

A Docker socket proxy that lets one client, such as Hermes Agent, use Docker within limits set by the operator.

## Language

**Policy**:
The rules and bind paths that decide what a client may do through one proxy. The operator gives it to the proxy at startup.
_Avoid_: config, config file, rules file
