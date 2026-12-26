# Setting up the sandbox lab

DeadDuck runs samples only on a second machine, inside Windows guests that are reset after every run. This guide says how to keep those guests away from the rest of your network.

**Nobody has tried this guide on a real lab yet.** The firewall rules were tried on a small copy of the network, with a guest, your computer and an internet server. They do not protect against malware that breaks out of the guest itself.

## What you need

- A separate computer with Ubuntu 24.04 that holds nothing you care about. A rough start is 8 CPU cores, 32 GB of memory and a 1 TB SSD
- A Windows 10 or 11 installation and licence for the guest
- The addresses of both machines. This guide uses `192.168.1.10` for your computer and `192.168.1.5` for the sandbox machine

```
your computer ───── sandbox machine ───── guests
192.168.1.10        192.168.1.5
                    192.168.100.1         192.168.100.2 and up
```

## 1. Install CAPE

Follow [CAPE's own guide](https://capev2.readthedocs.io/en/latest/installation/index.html). Read its scripts before you run them. When it gets to the network:

- Make the guests' network **isolated** in virt-manager, with the address range `192.168.100.0/24`. Never bridge it to a real network card, because bridged traffic goes past the firewall rules below
- Give each guest a fixed address in that range
- Keep guests apart from each other: add `<port isolated='yes'/>` to each guest's network card with `virsh edit`

## 2. Settings in CAPE

`conf/cuckoo.conf`:

```ini
[resultserver]
ip = 192.168.100.1
```

`conf/routing.conf`:

```ini
[routing]
route = drop
internet = none
drop = yes

[inetsim]
enabled = yes
server = 192.168.100.1
interface = virbr1
```

`route` is what CAPE uses if nobody says otherwise. `[inetsim]` is the simulated internet: here, INetSim runs on the sandbox machine itself.

Then give yourself an API token, and set up DeadDuck with it as [this guide](sandbox.md) says.

## 3. Firewall rules

CAPE stops guests from getting through the sandbox machine as well. But it changes its rules for every run, a live route also leads to your own network unless you list that in CAPE, and guests can knock on other services of the sandbox machine. The rules below stay the same whatever CAPE does.

1. Copy [`tools/lab/firewall.nft`](../tools/lab/firewall.nft) to `/etc/deadduck-lab.nft` on the sandbox machine
2. Change the lines that begin with `define`. `ip address` shows the name of the guests' card
3. Load it: `sudo nft -f /etc/deadduck-lab.nft`
4. Load it at every start. Write `/etc/systemd/system/deadduck-lab.service`:

   ```ini
   [Unit]
   Description=Keeps sandbox guests away from the network
   DefaultDependencies=no
   Before=network-pre.target
   Wants=network-pre.target

   [Service]
   Type=oneshot
   RemainAfterExit=yes
   ExecStart=/usr/sbin/nft -f /etc/deadduck-lab.nft

   [Install]
   WantedBy=multi-user.target
   ```

   Then run `sudo systemctl enable --now deadduck-lab`

What they do:

- A guest reaches only the sandbox machine's report port and the simulated internet
- Nothing reaches a guest from outside
- The sandbox machine can answer your computer, but not connect to it. If your computer has an IPv6 address as well, add a line for that
- With a separate internet line or VPN in `define live`, guests reach the internet through it. Mail is blocked and traffic is limited

`flush ruleset` in another firewall setup removes these rules. Test again after every change to the firewall.

## 4. Prove it

[`tools/lab/guest_check.py`](../tools/lab/guest_check.py) tries to get from a guest to your computer.

1. On your computer, run `python3 guest_check.py listen`
2. Make sure that it can be reached at all, or the test proves nothing. On a third computer in your network, run `python3 guest_check.py probe 192.168.1.10`. It must say **REACHED**. If not, your computer's own firewall blocks it, so open port 47321 for the test
3. Copy the script into a guest and run the same command there. It must say **no contact**, and your computer must not print anything new
4. Do it once for each network mode that you allow. For each one, start a CAPE task with that route and run the script while the task is running
5. Name your router and other computers too: `probe 192.168.1.1 192.168.1.20`. The script lists ports that answered. In the simulated network that is normal, because the simulator answers for every address
6. Stop the listener, close the port again, and reset the guest to its snapshot

**If it says REACHED, do not run any malware.** Check the names and addresses in the rules first.

## 5. Check the reset

1. In a guest, leave a file on the desktop
2. Let CAPE run any harmless file
3. Look at the guest again. Your file must be gone

## 6. Linux programs

DeadDuck does not start Linux programs for you. [`tools/lab/linux_guest.py`](../tools/lab/linux_guest.py) runs one inside a Linux guest and records what it does with [Tracee](https://github.com/aquasecurity/tracee), which watches from the guest's kernel.

Prepare the guest once:

1. Install Ubuntu 24.04 in a guest on the same isolated network, with a fixed address
2. Get `tracee-x86_64.v0.24.1.tar.gz` from [Tracee's releases](https://github.com/aquasecurity/tracee/releases/tag/v0.24.1). Compare its SHA-256: `8cc56bd8c8dd3efadb0441c84849592affc48a71d3afbe7751a9e2014ef9ec85`
3. Copy `dist/tracee-static` out of it, and `linux_guest.py`, into the guest
4. In the guest, run `sudo touch /etc/deadduck-guest`. The recorder refuses to work on any computer without this file, so **never create it on a real one**
5. Do the test of [step 4](#4-prove-it) in this guest too, then take a snapshot

For each program:

1. Start from the snapshot and copy the program in
2. Run `sudo python3 linux_guest.py --tracee ./tracee-static dropper recording.jsonl`. It watches for 2 minutes, and `--seconds` changes that. `--user 1000` runs the program without root's rights
3. Copy `recording.jsonl` out, and reset the guest to the snapshot
4. On your computer, run `deadduck scan dropper recording.jsonl`

A program with root's rights can stop Tracee or change the recording. DeadDuck says so if Tracee ended early, but it cannot notice a careful forgery, so a quiet recording never proves that a program is harmless. DeadDuck treats the recording itself as hostile.
