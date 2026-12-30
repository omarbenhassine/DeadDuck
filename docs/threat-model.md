# Threat model

This page says what DeadDuck protects, from whom, and how. For each wall it names the tests that check it, or says **no test**. It describes what the code does in December 2026. No outside person has checked it yet.

## What is protected

1. **The analyst's computer**, and the network it is on
2. **The samples and the case**, which can hold a victim's data and show attackers that they were noticed
3. **The truth of the evidence.** A sample must not be able to invent a finding, hide one that a check returned, or approve something
4. **The tools themselves**: DeadDuck, its images and its installer

## From whom

| Who | What they can do |
|---|---|
| **The author of a sample** | Choose every byte of a file, its name and everything inside it. Knows DeadDuck's code, because it is public |
| **A website** that is open in the analyst's browser | Send requests to this computer |
| **Another user or program** on the computer | Connect to local ports, and see which commands run |
| **An AI program** that the analyst connected, which a sample may have fooled | Call every tool that it is offered |
| **Somebody who supplies a part**: a library, a tool or a base image | Change what is downloaded, or stop fixing it |
| **A colleague**, or a stranger on the network of a team server | Sign in, guess passwords, ask for cases of others |

## The walls

Test files are in `tests/unit`, unless the table says otherwise. The isolation tests run with real containers.

### 1. Between a sample and the computer

Each check opens one file in a new worker. The worker is a Docker container without a network, with a read-only disk, no administrator rights, and limits on memory, processors, processes and time. Inside it, [gVisor](decisions/0002-gvisor-inside-an-ordinary-container.md) stands between the tool and the computer's Linux kernel.

| If the sample takes over a tool, it cannot | Tests in `tests/isolation/test_worker.py` |
|---|---|
| Reach the internet, the computer or its network | `test_forbidden_actions_fail`, `test_computer_is_out_of_reach` |
| Change the sample, the tools or the worker's own program | `test_forbidden_actions_fail` |
| Gain rights | `test_analyser_has_no_capabilities`, `test_forbidden_actions_fail` |
| Talk to the computer's Linux kernel directly | `test_kernel_is_not_the_computers_own` |
| Use up the computer | `test_time_limit`, `test_memory_limit`, `test_disk_limit`, `test_process_flood`, `test_endless_text_is_cut` |
| Stay after the check | `test_nothing_is_left_behind`, `test_a_worker_stops_when_deadduck_is_killed`, `test_a_worker_keeps_its_own_time` |

Other users of the computer can read the command lines of all its programs. The passwords of samples are therefore on none: `test_a_request_with_a_password_is_on_no_command_line`.

**No test:** an attack on gVisor, Docker or the Linux kernel itself. The tests show that ordinary attempts fail. An unknown flaw in all of these walls at once would let a sample out. The outer container without gVisor is not tested by itself either.

### 2. Between a worker's answer and DeadDuck

Everything a worker sends is treated as hostile. DeadDuck reads sized blocks and never more than the limits allow. It checks the shape of every result, and drops each claim whose evidence lies outside the file.

| Attack | Tests |
|---|---|
| A broken or endless answer | `test_worker_stream.py`: `test_broken_answers_fail_safely`, `test_claimed_sizes_are_not_trusted`, `test_file_count_and_size_limits_keep_what_fits` |
| A result with a wrong shape or false evidence | `test_results.py`: `test_bad_shape_refuses_everything`, `test_false_evidence_drops_only_that_finding`, `test_random_damage_never_escapes_the_checker` |
| Links that lead out of the results folder | `tests/isolation/test_worker.py`: `test_links_are_not_followed` |
| An archive that contains itself, or far too many files | `test_schedule.py`: `test_archive_containing_itself_ends`, `test_case_limits_hold_work_until_raised` |

**What stays possible:** a sample that takes over a tool can make that tool keep silent, or make it claim something false about the sample's own bytes. It cannot change the results of other checks. A check without findings is therefore no proof that a file is safe.

### 3. Between a sample's text and the analyst's screen

| Attack | Tests |
|---|---|
| Control characters in names, sent to the terminal | `test_cli.py`: `test_json_never_contains_raw_control_characters`, `test_a_file_name_that_is_not_text` |
| Addresses that somebody could click | `test_cli.py`: `test_addresses_cannot_be_clicked` |
| Scripts in the report or in the web interface | `test_report.py`: `test_a_hostile_case_stays_plain_text`; `test_api.py`: `test_every_answer_has_the_safety_headers` |

### 4. Between other programs or websites and the web interface

The server listens only on this computer. Every request for data needs a secret token, and requests from other sites are refused.

| Attack | Tests in `test_api.py` |
|---|---|
| Connect from another computer | `test_only_this_computer_can_connect` |
| Ask for data without the token | `test_data_needs_the_token` |
| Send requests from a website | `test_other_websites_are_refused` |
| Use the link that opened the browser | `test_the_first_link_works_once`, `test_the_first_link_ends_soon` |

**Not protected:** programs that run under the analyst's own account. They can read the key, the samples and the cases.

### 5. Around stored samples

Samples are encrypted, so that nobody runs one by accident and antivirus does not delete it.

| Attack or accident | Tests in `test_store.py` |
|---|---|
| A sample lies readable on the disk | `test_disk_never_holds_the_sample` |
| Somebody changes, cuts or renames a stored file | `test_tampering_is_noticed`, `test_renamed_file_is_noticed` |
| Other users read the key | `test_key_is_created_once_and_private`, `test_exposed_or_damaged_key_is_refused` |
| A sample leaves DeadDuck ready to run | `test_export_needs_the_password` |
| A deleted sample can be recovered | `test_removed_sample_is_gone` |

**Not protected:** the database is not encrypted. It holds file names, findings and indicators, and other users cannot read it (`test_database.py`: `test_only_the_owner_can_read_the_file`). Use an encrypted disk. A drive or a backup can keep old copies of deleted data. **No test** checks the traces of a deleted case on a real drive.

### 6. Between an AI and the case

An AI sees only cases that a person shared, and has no tool for sharing, approving, deleting or exporting. What it suggests is marked and must point to real evidence.

| Attack | Tests |
|---|---|
| Reach a case that is not shared | `test_mcp.py`: `test_only_shared_cases_can_be_reached`, `test_a_file_of_another_case_cannot_be_named` |
| Do what only a person may do | `test_mcp.py`: `test_no_tool_for_what_only_a_person_may_do`, `test_a_run_in_the_sandbox_is_only_asked_for` |
| Orders to the AI, hidden in a sample | `test_injection.py`: `test_every_tool_with_every_nasty_argument`, `test_a_model_that_repeats_what_the_sample_says`, `test_the_case_cannot_end_its_own_marks` |
| Invent evidence | `test_ai.py`: `test_only_claims_with_real_evidence_are_kept` |

**Not protected:** a shared case goes to the company behind the AI, if the AI does not run on this computer. A fooled AI can still tell the analyst something false. **No test** used a real AI model.

### 7. Around running a sample in a sandbox (experimental)

| Attack or accident | Tests |
|---|---|
| A sample runs without a person's approval, or in another way than approved | `test_gate.py`: `test_an_approval_works_once_and_is_on_record`, `test_an_approval_is_for_one_exact_plan`, `test_nobody_else_makes_permits`; `test_sandbox.py`: `test_nothing_is_sent_without_an_approval` |
| A sample goes to a sandbox on the internet | `test_sandbox.py`: `test_a_sandbox_on_the_internet_is_refused` |
| The running sample reaches the computer's network | `tests/lab/test_firewall.py`: `test_a_guest_reaches_nothing_but_the_sandbox` |

**No test** used a real CAPE sandbox.

### 8. Around the team server (experimental, not part of the beta)

| Attack | Tests |
|---|---|
| Get in without an account, or by guessing | `test_team_server.py`: `test_nothing_without_signing_in`, `test_too_many_guesses`, `test_the_connection_must_be_encrypted` |
| See or change a case of somebody else | `test_rights.py`: `test_every_route_about_a_case_or_a_file_names_a_right`, `test_what_is_not_yours_does_not_exist`, `test_what_each_right_allows` |

**Not protected:** Python's own web server, on which it is built, is not made for open networks. Keep the server inside your own network. It has no second factor.

### 9. Around the parts that DeadDuck is made of

| Attack or accident | What stops it, and its test |
|---|---|
| A download was swapped | Every download in an image has a fixed checksum. `test_dockerfiles.py`: `test_a_build_downloads_only_exact_files` |
| A part of the installer was swapped | `test_make_bundle.py`: `test_a_download_that_is_not_the_expected_file_is_refused` |
| A library of the Python program or the web interface has a known flaw | `pip-audit` and `npm audit`, in every run of GitHub's checks |
| A package or tool inside an image has a known flaw | A weekly job compares every image with the public list of known flaws, and fails if a critical one could have been fixed for more than a week (`tools/scan_images.py`, `test_scan_images.py`: `test_only_critical_flaws_that_had_time_for_a_fix_fail`). It sees Debian, Python, Java and Go parts. It does **not** see tools that are plain files: gVisor's own code, 7-Zip, Ghidra, ILSpy, and the Java and .NET runtimes |
| The installer that you downloaded was swapped | [You can check its signature](verify.md). `tests/release/test_verify.py` runs those commands on a file that another project signed, and on wrong ones. DeadDuck's own signature is **not tested** before the first release |
| A pull request, a cache or a tool wants to get into a signed release | The job that signs runs nothing from the repository and waits for the owner. No job uses a cache. Every action and download is pinned. `test_check_release.py` holds the refusals. **No test** attacks the workflow itself |
| Somebody takes over the maintainer's GitHub account | **No test.** One person maintains DeadDuck, and nobody else has to approve a change. Such a person can sign a release too |

## Outside these walls

DeadDuck does not protect against a computer that is already taken over, somebody with administrator rights, or a stolen computer whose disk is not encrypted. It does not say whether a file is safe.

## When to change this page

Change it together with any change to a wall. A test checks that every test named here exists. If you find a way through a wall, see the [security policy](../SECURITY.md).
