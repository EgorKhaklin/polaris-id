# Polaris on your own computer

**Reader:** someone who wants to see Polaris run on a Mac or a Linux computer.
**Job:** start it, stop it, and start over. A server is [DEPLOYMENT.md](DEPLOYMENT.md).

This stack signs with a named development placeholder; a server signs with ML-DSA-65.

## What you need

- **Docker.** On a Mac, [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/):
  it runs on the current macOS and the two major versions before it, with at least 4 GB of memory.
  Open it once and accept its terms. On Linux, Docker Engine with
  [the Compose plugin](https://docs.docker.com/compose/install/linux/).
- **Git**, and an internet connection for the first start.

Polaris runs inside Docker. It installs nothing else on your computer.

## Start

```bash
git clone https://github.com/EgorKhaklin/polaris-id.git
cd polaris-id
./polaris.sh
```

The first start downloads and builds Polaris and takes several minutes. Later starts are shorter.
You see one line for each part as it is ready:

```
  POLARIS ID
  Identity token system

  Docker     ready
  Polaris    ready
  Database   ready
  Page       ready

  http://localhost:2222
```

Your browser opens that page. Choose **Sign in** and use one of the test accounts:

| User | Password | May |
|---|---|---|
| `admin` | `Admin@123!` | do everything |
| `operator` | `Operator@123!` | issue and manage credentials |
| `auditor` | `Auditor@123!` | read and audit |

The page is answered to this computer only. On a Mac you can also double-click `Polaris.command`.

## Stop

```bash
./polaris.sh stop
```

Polaris runs until you stop it, also after you close the browser or the terminal. What you
entered stays in its database for the next start.

## Start over

```bash
./polaris.sh reset
```

This names what it removes (the containers, the built image and the database of this one Docker
Compose project) and removes it when you type `yes`. The next start makes a fresh database. To
remove the rest, delete the `polaris-id` folder after the reset, and in Docker the PostgreSQL
image and the build cache.

## If something is in the way

- **Port 2222 is in use.** Choose another: `POLARIS_HOST_PORT=5050 ./polaris.sh`.
- **A step fails.** The message says what to do and where the log is: `polaris-state/polaris.log`.
- **The page shows an error.** `./polaris.sh logs` shows what Polaris and its database write.

## If you downloaded the zip

macOS asks before it opens a downloaded `Polaris.command`:

1. Double-click `Polaris.command`, and close the message.
2. Open **System Settings > Privacy & Security**, scroll down, and choose **Open Anyway**.
3. Confirm with **Open**. From then on a double-click opens it.

These are [Apple's steps](https://support.apple.com/en-us/102445). A `git clone` needs none of them.
