import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from keyfence import hooks

_REPO_ROOT = Path(__file__).resolve().parent.parent

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("path", [
    "/work/.env", ".env.local", "/work/prod.env", "/home/u/.envrc", "/etc/ssl/server.pem",
    "/home/u/.ssh/id_ed25519", "/home/u/.ssh/known_hosts", "/home/u/.aws/credentials",
    "/home/u/.docker/config.json", "/work/credentials.json", "/work/gcp-credentials.json",
    "/work/secrets.yaml", "/work/terraform.tfvars", "C:\\Users\\u\\.netrc", "/work/service-account-prod.json",
])
def test_sensitive_paths(path):
    assert hooks.is_sensitive(path)


@pytest.mark.parametrize("path", [
    "/work/.env.example", "/work/README.md", "/work/src/main.py", "/home/u/.ssh/id_rsa.pub",
    "/work/environment.md", "/work/keys/index.ts", "/work/config.json",
])
def test_safe_paths(path):
    assert not hooks.is_sensitive(path)


def test_a_case_folding_letter_that_opens_a_sensitive_name_is_refused():
    for path in ["/home/u/.\u017fsh/deploy", "/home/u/.\u017fsh/id_rsa", "/work/prod.tfvar\u017f",
                 "/work/credential\u017f.json", "/work/\u017fecrets.yaml"]:
        assert hooks.is_sensitive(path), path


def test_the_private_key_beside_the_mitmproxy_ca_certificate_is_still_refused():
    path = "~/.mitmproxy/mitmproxy-ca.pem"
    assert hooks.is_sensitive(path)
    reason = hooks.decide({"tool_name": "Read", "tool_input": {"file_path": path}})
    assert reason and "mitmproxy-ca.pem" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {path}"}})


@pytest.mark.parametrize("path", [
    "~/.mitmproxy/mitmproxy-ca-cert.pem", "/tmp/keyfence-conffdir/mitmproxy-ca-cert.pem",
])
def test_the_mitmproxy_ca_certificate_keyfence_hands_to_every_child_is_allowed(path):
    assert not hooks.is_sensitive(path)
    command = f"CARGO_HTTP_CAINFO={path} keyfence exec -- cargo search serde --limit 1"
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat .env*",
    "ls .env*",
    "grep -r KEY .env*",
    "rm .env*",
    "tar czf backup.tgz .env*",
    "cat .env?",
    "cat id_rsa*",
    "cat ~/.aws/credentials*",
])
def test_a_trailing_glob_does_not_hide_a_secret_file(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "cat *.md",
    "ls *.py",
    "rg TODO src/",
    "cat .env.example",
    "cat key.pub",
    "mv a.txt b.txt",
])
def test_a_glob_that_names_nothing_sensitive_is_still_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_paths_in_command_reports_the_word_and_the_name_without_the_glob():
    assert hooks.paths_in_command("cat .env*") == [".env*", ".env"]
    assert hooks.paths_in_command("cat .env") == [".env"]


@pytest.mark.parametrize("command", [
    "declare -p X",
    "declare -p X Y",
    "typeset -p X",
    "declare -px X",
    "typeset -px X",
    "declare X",
    "typeset X",
    "declare -f my_func; env",
    "typeset -f fn | printenv",
    "declare -x X; set",
    "declare -f; env",
])
def test_a_named_parameter_dump_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "declare -f",
    "declare -F",
    "declare -fx",
    "declare -f my_func",
    "typeset -f",
    "declare -x X=1",
    "export X=1",
    "declare -x X",
    "declare -a arr",
    "declare -A map",
    "declare -i n",
    "typeset -r CONST",
])
def test_a_function_listing_or_an_assignment_stays_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "x=.e*; cat $x",
    "x='.e*'; cat $x",
    'x=".e*"; cat $x',
    "export x=.e*; cat $x",
])
def test_a_glob_stored_in_an_assignment_is_refused_at_the_read(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "FOO=1 grep \"id_*\" src",
    "FOO=1 make",
    "x=1; echo $x",
    "x=hello; echo $x",
])
def test_an_assignment_that_holds_no_glob_keeps_the_command_read(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_a_glob_that_stands_in_for_a_character_of_the_name_is_refused():
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat ~/.aws/credential?"}})


@pytest.mark.parametrize("command", [
    "cat .en?",
    "cat .e?v",
    "cat .e*",
    "cat creden*.json",
    "cat creden?ials.json",
    "cat id_*",
    "cat id_rs?",
    "cat .ssh/id_*",
    "cat *.tfvars",
    "cat secrets.*",
    "cat service-account*.json",
    "cat .en[!a]",
    "cat .en[^a]",
    "cat .en[[:alpha:]]",
    "cat .en[u-\\w]",
    "cat .en[]v]",
    "cat ./[.]env",
    "cat .[e]nv",
    "cat .env.*",
    "cat prod.en?",
    "cat server.ke?",
    "cat tls.pe?",
    "cat prod.tfvar?",
    "cat gcp-credential?.json",
    "cat prod.en[!x]",
    "cat secrets.yam?",
    "cat id_ed2551?",
    "cat service-account-x.jso?",
    "cat x-credentials.jso?",
    "cat pr*.en?",
    "cat prod.en*",
    "cat server.ke*",
    "cat tls.pe*",
    "cat prod.e*v",
    "cat *.en?",
    "cat *.pe?",
    "cat *.ke?",
    "cat *.tfvar?",
    "cat *d_rsa",
    "cat x/*ecrets.json",
    "cat x/*redentials",
    "cat x/*ubeconfig",
    "cat ?d_rsa",
    "cat docs/secret?.yaml",
    "cat x/id[A-z]rs?",
    "cat x/[A-z]netr?",
    "cat CERT.PE[[:upper:]]",
    "cat .en[\\]v]",
    "cat .en[!\\]]",
    "cat .git[a\\-c]credentials",
    "cat .en[[.v.]]",
    "cat .en[[=v=]]",
    "cat .git[[.-.]]credentials",
    "cat .en[[.a.]-z]",
    "cat .en[a-[.z.]]",
    "cat .en[[.ch.]]",
    "cat .git[[.hyphen.]]credentials",
    "grep = .en?",
    "grep '' .en?",
    "grep -c rg .en?",
    "cat .npm*",
    "cat .n*",
    "cat rg .en?",
    "cat grep ./.e*",
    "head -50 ack .en?",
    "cat git grep .en?",
    "grep -v -eZZZ .en?",
    "grep -veZZZ .en?",
    "grep -v -e -q .en?",
    "grep -v -- -q .en?",
    "rg --hidden -g .en? -v ZZZ",
    "grep -r --include .en? -v ZZZ .",
    'grep foo ".e*"',
    'cat .e"n"?',
    'cat ".en"?',
    "cat .\\en?",
])
def test_a_glob_that_only_the_shell_can_resolve_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "grep '[^a-z]' f.txt",
    "sed 's/[[:space:]]//' f.txt",
    "cat notes[1].md",
    "cat .env.example",
    "ls *.md",
    "ls /proc/*/",
    "cat **/*.ts",
    "ls src/**",
    "grep -r '[:alpha:]' src/",
    "cat file[0-9].log",
    "cat a[bc]d.txt",
    "cat [[:space:]].txt",
    "cat .env[[:alpha:]]",
    "cat .env[[:punct:]]",
    "cat .env[0-9]x",
    "cat *.json",
    "find . -name '*.json'",
    "grep -r x --include=*.json .",
    "cat package*.json",
    "cat ./npmrc?",
    "cat ./kubeconfig.yaml?",
    "ls .*",
    "ls -la .*",
    "for f in .*; do echo $f; done",
    "ls *.*",
    "rm *.*",
    "ls *.t*",
    "cat config.*",
    "cat settings.*",
    "ls s*.py",
    "ls src/c*",
    "ls ~/.sshd*",
    "cat notes*",
    "cat **",
    "cat *a*",
    "cat *.yaml",
    "cat *.pub",
    "cat x/id[a-z]rs?",
    "cat x/id_Ars?",
    "ls ????.txt",
    "ls ????.md",
    "find . -name '????.csv'",
    "ls docker-compose.*",
    "ls .eslintrc.*",
    "ls tsconfig.*",
    "find . -name 'Dockerfile.*'",
    "sed 's/old.*/new/' f.txt",
    "awk '/error.*/' app.log",
    'grep -rn --include=*.py "def test_.*" .',
    'rg -t py "TODO.*" src',
    'grep -e foo -e "bar.*" src',
    "grep cred.* src",
    "curl localhost:3000/api/items?key=abc",
    "http :8000/items?key=x",
    'grep -rn "from .*config import" .',
    'rg "const api_?key =" src',
    "sed -E 's/api_?key/apiKey/g' app.py",
    "jq '.[] | .e*' f.json",
    "cat <<EOF\nit's\nEOF\nls .*",
    "echo \"it's\"; ls .*",
    "echo $'it\\'s' ; ls .*",
    "ls -d */ # list dirs id_*",
])
def test_a_glob_that_cannot_reach_a_secret_file_is_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "sed -e'e cat .e*' f",
    "sed -e's/.e*//' f",
    "awk -f.e* x",
])
def test_a_glob_attached_to_a_short_option_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "ls -la",
    "rm -rf build/*",
    "grep -rn 'x' .",
    "tar -czf out.tgz src",
    "ls " + "-a" * 3000,
])
def test_a_short_option_without_an_attached_glob_stays_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "eval echo '$(cat .e*)'",
    'eval "cat \\".e*\\""',
    "bash -c 'cat id_*'",
    "sh -c 'cat id_r*'",
    "bash -c 'cat .npmr?'",
    "bash -lc 'cat id_*'",
    "bash -ce 'cat id_*'",
    "bash -o pipefail -c 'cat id_*'",
    "bash --norc -c 'cat id_*'",
    "zsh -c 'cat id_*'",
    "bash -c -x 'cat id_*'",
    "bash -c -- 'cat id_*'",
    "bash -O extglob -c 'cat id_*'",
    "bash --rcfile x -c 'cat id_*'",
    "bash +o posix -c 'cat id_*'",
])
def test_a_glob_in_a_word_that_a_shell_runs_again_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "cat '.e'nv",
    "cat .e\\nv",
    "cat $'\\056env'",
    "cat $'\\x2eenv'",
    "cat $'\\056'en*",
    'cat ".e"nv',
    "cat .e''nv",
    "cat $'.env'",
    "cat $'.env\\0x'",
    "cat $'.env\\x00'",
    "cat $'.env\\c@x'",
    "cat $'.e\\0zz'nv",
])
def test_a_secret_file_name_split_by_quotes_or_escapes_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "bash x.sh grep -e id_* f",
    "bash run.sh cat id_*",
    "bash -c 'echo hi' grep -e id_* f",
    "bash -o pipefail grep -e id_* f",
    "bash --norc grep -e id_* f",
    "bash run.sh --file=id_*",
    "bash run.sh +file=id_*",
    "bash --rcfile=id_* -c 'x'",
])
def test_a_glob_in_the_arguments_of_a_shell_head_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "/usr/bin/sudo grep -e id_* f",
    "/usr/bin/env git grep -e id_*",
])
def test_a_wrapper_named_by_its_path_does_not_read_a_search_pattern(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


def test_a_word_that_belongs_to_a_shell_script_file_is_read_as_a_word():
    assert hooks.decide({"tool_name": "Bash",
                         "tool_input": {"command": "bash run.sh -c 'cat id_*'"}}) is None


@pytest.mark.parametrize("command", [
    "/bin/sh -c 'cat id_*'",
    "/bin/bash -c 'cat id_*'",
    "/usr/bin/env bash -c 'cat id_*'",
    "/usr/bin/sed '1e cat id_*' f",
])
def test_a_program_named_by_its_path_runs_the_word_again(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    'eval "$(ssh-agent -s)"',
    "eval echo hello",
    "bash -c 'make test'",
    "sh -c 'echo hi'",
    'bash -c \'echo "$0"\' \'cat id_*\'',
    "bash script.sh",
])
def test_a_word_that_a_shell_runs_again_without_a_glob_stays_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "sed '1e cat id_*' f",
    "sed '1ecat id_*' f",
    "sed '$e cat id_*' f",
    "sed '1,3e cat id_*' f",
    "sed '1~2e cat id_*' f",
    "sed '/x/e cat id_*' f",
    "sed '/x/!e cat id_*' f",
    "sed '/x/Ie cat id_*' f",
    "sed '/x/,+2e cat id_*' f",
    "sed '\\%x%e cat id_*' f",
    "sed '{1e cat id_*;}' f",
    "sed 'N;e cat id_*' f",
    "sed --expression='1e cat id_*' f",
    "sed '1 e cat id_*' f",
    "sed '1{e cat id_*;}' f",
    "sed '/x/{e cat id_*;}' f",
    "sed '/a\\/b/e cat id_*' f",
    "sed '/x/Me cat id_*' f",
    "sed '1e echo; cat id_*' f",
    "sed '1{e cat id_*\n}' f",
])
def test_the_text_of_a_sed_e_command_is_read_as_a_command_line(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "sed 's/x/y/' f",
    "sed '1e' f",
    "sed '/^e/!d' f",
    "sed 'b end' f",
    "sed '# e cat id_*' f",
    "sed '1 w out.txt' f",
    "sed 's/x/e y/' f",
    "sed '/x/ge echo hi' f",
    "sed '/x/pMe echo hi' f",
])
def test_a_sed_script_that_runs_no_command_stays_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_a_long_sed_script_is_read_quickly():
    started = time.perf_counter()
    for script in (";/" * 20000, "{/" * 20000, "e x\n" * 5000, "1" * 20000 + "e x", "/" * 20000):
        hooks._sed_e_texts(script)
    assert time.perf_counter() - started < 2


def test_a_sed_script_of_unmatched_addresses_is_decided_quickly():
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": "sed '" + "{/" * 20000 + "' f"}})
    assert time.perf_counter() - started < 4


@pytest.mark.parametrize("command", [
    "cat '.env.example'",
    "echo $'a\\tb'",
    "printf '%s\\n' x",
    "echo $'a\\0b'",
    "printf $'%s\\0' x",
])
def test_a_quoted_ordinary_name_or_escape_stays_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat /dev/null 'the GPU driver.**'",
    "cat 'driver.**'",
    "cat '3x.**' /dev/null",
    "cat '.en?'",
    "sudo head 'driver.**'",
])
def test_a_single_quoted_argument_of_a_file_reader_is_a_literal_name(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat 'driver.env'",
    "cat '.env'",
    "cat '.en'?",
    'cat ".en?"',
    "cat $'.en?'",
])
def test_a_quoted_word_that_names_a_secret_or_is_not_single_quoted_is_still_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "env 'cat .e*'",
    "sudo 'cat .e*'",
    "eval 'cat .e*'",
    "bash -c 'cat .e*'",
    "timeout 5 sh -c 'cat .e*'",
    "docker exec c sh -c 'cat .e*'",
    "find . -exec sh -c 'cat .e*' \\;",
    "su -c 'cat .e*'",
    "watch 'cat .e*'",
    "ssh host cat '.e*'",
    "git log -p -- '.e*'",
    "tar -xOf a.tar --wildcards '.e*'",
    "unzip -p a.zip '.e*'",
    "scp 'host:.e*' /tmp/",
])
def test_a_single_quoted_word_a_shell_or_the_command_itself_expands_is_still_read_as_a_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


def test_a_glob_that_reaches_an_ordinary_name_too_is_allowed():
    assert hooks.globs_naming_sensitive("cat .*") == []
    assert hooks.globs_naming_sensitive("cat *.*") == []
    assert hooks.globs_naming_sensitive("cat .e*") == [".e*"]
    assert hooks.globs_naming_sensitive("cat id_*") == ["id_*"]


@pytest.mark.parametrize("command", [
    'rg "cred.*" src',
    'grep -r "process\\.env\\.[A-Z_]*" src',
    'git grep -n "key.*=" -- \'*.py\'',
    'grep "id_*" src',
    'ack "cred.*" src',
    'FOO=1 grep "id_*" src',
    'grep -A 3 "id_*" src',
    'grep -r 2>/dev/null "cred.*" src',
    "grep -e foo -e 'id_*' src",
    "grep --regexp='id_*' src",
    "rg -e 'cred.*' -g '*.py'",
])
def test_the_pattern_of_a_search_command_is_not_read_as_a_file_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "grep -rh --include='.en?' '' .",
    "rg --hidden -g '.en?' ''",
    "git grep -h '' -- '.en?'",
    "ag '' -G '.en?'",
    "grep -e '' ''.en?''",
    "grep -vex '.en?'",
    "git grep -vex '.en?'",
    "git grep -e x -- '.en?'",
    "rg -g'.en?' x",
    "rg --glob='.en?' x",
    "grep -f '.en?' x",
    "grep -r --inc '.en?' '' .",
    "grep -r --incl='.en?' x .",
    "rg --foo='.en?' x",
])
def test_a_word_that_the_search_command_expands_itself_is_not_read_as_its_pattern(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "echo it\\'s && cat .en? && echo it\\'s",
    'echo \\" ; cat .en? ; echo \\"',
    "# it's\ncat .en?\n# it's",
    "cat <<X\nit's\nX\ncat .en?\necho '",
    "cat <<-X\n\tit's\n\tX\ncat .en?",
    "echo `#x` ; cat .en?",
    "echo $'\\'' ; cat .en? ; echo $'\\''",
    "bash <<EOF\ncat \".en\"?\nEOF",
    "bash <<'EOF'\ncat .\\en?\nEOF",
    "bash <<'EOF'\ncat '.en'?\nEOF",
    "x=$((1<<2))\ncat \".en\"?",
    "cat <<'a\\b'\nhi\na\\b\ncat \".en\"?",
])
def test_a_quote_that_the_shell_does_not_pair_does_not_hide_a_command(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


def test_a_long_heredoc_run_is_decided():
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat <<A\n" + "cat <<A\n" * 3000}}) is None


@pytest.mark.parametrize("command", [
    "python3 - <<'EOF'\nprint(\"skill text: the GPU driver.**\")\nEOF",
    "python3 - <<\"EOF\"\nprint(\"skill text: the GPU driver.**\")\nEOF",
    "python3 - <<\\EOF\nprint(\"skill text: the GPU driver.**\")\nEOF",
    "python3 <<'EOF'\nprint(\"downloads.**\")\nEOF",
    "cat > notes.md <<'EOF'\n**Best.**\nEOF",
    "cat > notes.md <<'EOF'\n**Best.**\nEOF\ngit add notes.md",
    "cat <<-'EOF'\n\t.en?\n\tEOF",
    "cat <<'EOF' | grep x\n.en?\nEOF",
])
def test_a_quoted_heredoc_no_shell_reads_is_not_read_as_a_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "bash <<'EOF'\ncat .e?*\nEOF",
    "sh <<'EOF'\ncat .e?*\nEOF",
    "zsh <<'EOF'\ncat .e?*\nEOF",
    "bash <<\"EOF\"\ncat .e?*\nEOF",
    "bash <<\\EOF\ncat .e?*\nEOF",
    "bash -s arg <<'EOF'\ncat .e?*\nEOF",
    "/bin/bash <<'EOF'\ncat .e?*\nEOF",
    "eval <<'EOF'\ncat .e?*\nEOF",
    "sudo bash <<'EOF'\ncat .e?*\nEOF",
    "sudo -u root bash <<'EOF'\ncat .e?*\nEOF",
    "sudo -s <<'EOF'\ncat .e?*\nEOF",
    "timeout 5 bash <<'EOF'\ncat .e?*\nEOF",
    "cat <<'EOF' | bash\ncat .e?*\nEOF",
    "python3 - <<'EOF'\nimport os; os.system('cat .e*')\nEOF",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run('cat .e*', shell=True)\nEOF",
    "python3 - <<'EOF'\nimport os; print(os.popen('cat .e*').read())\nEOF",
    "perl <<'EOF'\nprint `cat .e*`;\nEOF",
    "perl <<'EOF'\nprint qx{cat .e*};\nEOF",
    "perl <<'EOF'\nopen(F, 'cat .e* |'); print <F>;\nEOF",
    "ruby <<'EOF'\nputs %x(cat .e*)\nEOF",
    "node <<'EOF'\nconsole.log(require('child_process').execSync('cat .e*').toString())\nEOF",
    "php <<'EOF'\n<?php echo shell_exec('cat .e*');\nEOF",
    "osascript <<'EOF'\ndo shell script \"cat .e*\"\nEOF",
    "bash <<'EOF' | cat\ncat .e?*\nEOF",
    "bash <<'EOF' && echo done\ncat .e?*\nEOF",
    "(bash <<'EOF')\ncat .e?*\nEOF",
    "source /dev/stdin <<'EOF'\ncat .e?*\nEOF",
    ". /dev/stdin <<'EOF'\ncat .e?*\nEOF",
    "ssh host <<'EOF'\ncat .e?*\nEOF",
    "su <<'EOF'\ncat .e?*\nEOF",
    "cat <<'EOF' |\ncat .e?*\nEOF\nbash",
    "(cat <<'EOF'\ncat .e?*\nEOF\n) | bash",
    "cat <<'EOF' | $SHELL\ncat .e?*\nEOF",
    "cat > run.sh <<'EOF'\ncat .e?*\nEOF\nbash run.sh",
])
def test_a_quoted_heredoc_a_shell_may_read_is_still_read_as_a_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "python3 - <<EOF\nprint(\"driver.**\")\nEOF",
    "cat <<EOF\ndriver.**\nEOF",
])
def test_an_unquoted_heredoc_is_still_read_as_a_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    'sed -i "s/.e*//" f',
    "echo '*.k*' >> .gitignore",
    "printf '%s\\n' '.e*' > patterns.txt",
    "awk '/id_*/' log.txt",
    "sed -n '/id_*/p' log.txt",
    "sed -e 's/a/b/g' -e '/.e*/d' f",
    "sed -i 's|id_*|x|g; 3,$d' f",
    "sed -n -e '/id_*/p' -e '$=' f",
    "sed --expression '/.e*/d' f",
    "gawk -F, -v n=2 '/id_*/ { print $n }' f",
    "awk -- '/.e*/' f",
    "sed -l 70 -n '/id_*/p' f",
    "sed --line-length 70 '/.e*/d' f",
    "awk --assign n=2 '/id_*/ { print $n }' f",
    "printf '%s\\n' '.e*' '*.k*' >> .gitignore && true",
    "echo '.e*'",
    "cd x && echo '*.k*' >> .gitignore",
    "sudo sed -i 's/.e*//' f",
    "FOO=1 awk -F: '$1 ~ /id_*/ { print $2 }' f",
    "awk '/.e*/' f > out.txt",
    "sed '/.e*/d' error.log",
    "sed -n '/id_*/p' e1.txt",
])
def test_a_quoted_text_word_of_a_text_command_is_not_read_as_a_file_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat $(echo '.e*')",
    "cat `printf '.e*'`",
    "cat \"$(echo '.e*')\"",
    "cat $(true; echo '.e*')",
    "echo 'cat .e*' | sh",
    "printf 'cat .e*' | bash",
    "sed '1e cat .e*' f",
    "sed 's/^/cat .e*/e' f",
    "sed -e 's/a/b/' -e '1e cat .e*' f",
    "sed '1e echo \".e*\"' f",
    "sed 's/x/cat .e*/' f | sh",
    "eval echo '.e*'",
    "echo 'cat .e*' > p; sh p",
    "echo 'cat .e*' > p && . p",
    "source <(echo 'cat .e*')",
    "python3 <(echo 'cat .e*')",
    "printf 'cat .e*' > >(python3 x.py)",
    "( echo 'cat .e*' ) | python3 x.py",
    "eval $(:) awk 1 '.e*'",
    "eval `:` awk 1 '.e*'",
    "sed -e 's/.*/cat .e*/' -e e f",
    "sed -e 's/$/ .e*/' -e 's/^/cat /e' f",
    "sed -ne 's/.*/cat .e*/' -e e f",
    "sed -f script.sed 's/.e*//' f",
    "sed --e 's/.*/cat .e*/' --e e f",
    "sed --expr='s/.*/cat .e*/' f",
    "sed -n --f p 's/.e*//' f",
    "echo 'cat .e*' > p; awk -bf p",
    "echo 'cat .e*' > p; gawk --fi p",
    "echo 'cat .e*' > p; gawk -l p 1",
    "echo 'cat .e*' > p; awk -W exec p",
    "printf 'break 1\\nrun\\neval system(\"cat %s\")\\n' '.e*' | gawk -D 'BEGIN{x=1}'",
    "printf 'break 1\\nrun\\neval system(\"cat %s\")\\n' '.e*' > p; gawk -Dp 'BEGIN{x=1}'",
    "printf 'break 1\\nrun\\neval system(\"cat %s\")\\n' '.e*' > p; gawk --debug=p 'BEGIN{x=1}'",
    "echo 'cat .e*' > p; sed e p",
    "awk -v 'c=cat .e*' 'BEGIN{system(c)}'",
    "awk '{system(c)}' 'c=cat .e*' /etc/hostname",
    "awk -f prog.awk '.e*'",
    "gawk 'BEGIN{f=\"sys\" \"tem\"; @f(\"cat .e*\")}'",
    "echo 'cat .e*' > p; awk '{system($0)}' p",
    "printf '%s\\n' '.e*' > p; cat $(cat p)",
    "printf '%s\\n' '.e*' > p; read x < p; cat $x",
    "echo 'cat .e*' > p; /bin/sh p",
    "echo 'cat .e*' > p; $SHELL p",
    "echo 'cat .e*' > p; s\\h p",
    "echo 'cat .e*' > p; 's'h p",
    "echo 'cat .e*' > p; if :; then . p; fi",
    "echo 'cat .e*' > p; command . p",
    "echo 'cat .e*' > p; chmod +x p; ./p",
    "echo 'cat .e*' > p; ash p",
    "echo 'x' &> >(cat .e*)",
    "echo 'cat .e*' > p && git -c core.hooksPath=. status",
    "printf -v x '.e*'; cat $x",
    "printf -v x '.e*'; sed -n p $x",
    "echo 'cat .e*' > p; printf -v 'a[$(sh p)]' x",
    "echo 'cat .e*' > p; printf '-va[$(sh p)]' x",
    "printf -v x '.e*'; echo \"$(sed -n p ${x})\"",
    "awk 'BEGIN{system(\"cat .e*\")}'",
    "awk 'BEGIN { print \"cat .e*\" | \"sh\" }'",
    "echo .e*",
    "sed 's/a/b/' .e*",
])
def test_a_text_word_on_a_line_that_could_run_it_is_read_as_a_glob(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "sed '" + " " * 100000 + "x' f",
    "sed '" + " ;" * 50000 + "x' f",
    "awk '" + "\"x\" " * 20000 + "system'",
    "awk '|\"" + "\\\"" * 50000 + "'",
])
def test_a_long_text_command_is_decided_quickly(command):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert reason is None


@pytest.mark.parametrize("command, refused", [
    ("awk 'system" + '"\\' * 10000 + "' f", False),
    ("awk 'system" + '"\\' * 20000 + "' f", False),
    ("cat .en?; awk '|" + '"\\' * 50000 + "'", True),
    ("awk '|\"" + '\\"' * 8000 + "\\\nx'", False),
])
def test_an_awk_string_that_ends_in_a_backslash_is_decided_quickly(command, refused):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert bool(reason) is refused


def test_a_path_after_a_search_pattern_is_still_read_as_a_glob():
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "grep x .e*"}})
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "rg pat .e*"}})


@pytest.mark.parametrize("glob", ["*.*", "*.j*", "*.p*", "i*", "[a-z]*"])
def test_a_wide_glob_in_the_grep_tool_is_allowed(glob):
    payload = {"tool_name": "Grep", "tool_input": {"pattern": "x", "glob": glob}}
    assert hooks.decide(payload) is None


def test_a_posix_class_survives_the_word_splitter():
    assert hooks.globs_naming_sensitive("cat .en[[:alpha:]]") == [".en[[:alpha:]]"]
    assert hooks.globs_naming_sensitive("cat .en[[:nope:]]") == []
    assert hooks.globs_naming_sensitive("sed 's/[[:alpha:]]//' .env") == []


@pytest.mark.parametrize("word, members", [
    ("[a-c]", {"a", "b", "c"}),
    ("[]v]", {"]", "v"}),
    ("[u-\\w]", {"u", "v", "w"}),
    ("[a\\-c]", {"a", "-", "c"}),
    ("[\\]v]", {"]", "v"}),
    ("[[.v.]]", {"v"}),
    ("[[=v=]]", {"v"}),
    ("[[.a.]-z]", set("abcdefghijklmnopqrstuvwxyz")),
    ("[a-[.z.]]", set("abcdefghijklmnopqrstuvwxyz")),
    ("[[:digit:]]", {str(digit) for digit in range(10)}),
    ("[[:upper:]]", set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")),
])
def test_class_members_reads_the_shell_forms_of_a_class(word, members):
    assert hooks._class_members(word[1:-1]) == members


def test_a_word_with_more_stars_than_the_matcher_walks_is_refused():
    assert hooks.decide({"tool_name": "Bash",
                         "tool_input": {"command": "cat x/" + "*" * 600 + ".y"}})


def test_many_globs_are_decided_quickly():
    for command, refused in (
            ("cat " + " ".join("[[:alpha:]]x" for _ in range(2000)), False),
            ("cat " + " ".join("*a*" for _ in range(2000)), False),
            ("cat " + " ".join("[a[[:alpha:]]b]" for _ in range(500)), False),
            ("cat " + ".e" * 4000 + "?", False),
            ("cat ./*?" * 20 + "#", False),
            ("cat a" + "*" * 40 + "#", False),
            ("cat " + "*?[a-z]" * 20 + "#", False),
            ("cat " + "x" * 500 + "*" + "y" * 500 + "#", False),
            ("cat " + "x/[]a-\U0010FFFF]" * 200, False),
            ("cat ." + "[[::" * 1500, False),
            ("cat ." + "[[::" * 5000, False),
            ("cat " + "[a" * 5000, False),
            ("cat " + "[" * 3000, False),
            ("cat ./[" + "[:" * 6000 + "x]", False)):
        started = time.perf_counter()
        decision = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < 4.0, command[:40]
        assert bool(decision) is refused, command[:40]


@pytest.mark.parametrize("command", [
    "cat " + " ".join("./" + ("?" * 7 + "*") * 31 + "?" * 30 + "zq" + str(i) for i in range(350)),
    "cat " + " ".join("." + ("?" * 30 + "*") * 8 + str(i) for i in range(2000)),
])
def test_a_long_line_of_many_wildcard_words_is_refused_quickly(command):
    started = time.perf_counter()
    assert "would take too long" in hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 8


def test_a_long_file_written_through_a_heredoc_is_allowed_quickly():
    command = "cat > a.ts <<'EOF'\n" + "".join(
        f"const v{i} = user{i}?.profile?.name ?? items{i}[i].title;\n" for i in range(2000)) + "EOF\n"
    started = time.perf_counter()
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None
    assert time.perf_counter() - started < 8


def test_too_many_wildcards_are_refused_as_too_slow_to_check():
    command = "cat " + " ".join("./" + ("?" * 7 + "*") * 31 + "?" * 30 + "zq" + str(i) for i in range(350))
    assert "would take too long" in hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    glob = " ".join("./" + ("?" * 7 + "*") * 31 + "?" * 30 + "zq" + str(i) for i in range(350))
    assert "would take too long" in hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", "glob": glob}})


def test_paths_in_command():
    cmd = "cat .env && cp ~/.aws/credentials /tmp/x && grep TOKEN ../secrets/prod.env | head; ls ~/.ssh/id_rsa"
    found = hooks.paths_in_command(cmd)
    assert ".env" in found and "~/.aws/credentials" in found and "../secrets/prod.env" in found
    assert "~/.ssh/id_rsa" in found
    assert "cat" not in found and "TOKEN" not in found and "head" not in found
    assert hooks.paths_in_command("ls -la --color=auto") == []


SAME_FILE_KINDS = [
    "secrets.yaml", "secrets.json", "db.secret", "db.secrets", "service-account.json",
    "service-account-prod.json", "kubeconfig", "prod.kubeconfig", ".envrc", "id_dsa", "_netrc",
    "store.keystore", ".gnupg/secring.gpg", ".env", "id_rsa", "credentials.json", "terraform.tfvars",
    "app.p12", "cert.pfx", "trust.jks", "key.ppk", "passwords.kdbx", ".npmrc", ".pypirc",
    ".git-credentials", "gcp-credentials.json", ".aws/credentials", ".docker/config.json",
    ".kube/config", ".ssh/known_hosts",
]


@pytest.mark.parametrize("name", SAME_FILE_KINDS)
def test_bash_refuses_every_file_kind_the_read_tool_refuses(name):
    path = f"/proj/{name}"
    read = hooks.decide({"tool_name": "Read", "tool_input": {"file_path": path}})
    bash = hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {path}"}})
    assert read and bash and path in bash
    assert hooks.decide({"tool_name": "bash", "tool_input": {"command": f"cat {path}"}})


@pytest.mark.parametrize("command", [
    "cat .kube/config", "cat .ssh/known_hosts", "cat .docker/config.json", "cat .gnupg/secring.gpg",
    'cat "/proj/secrets.yaml"', "cat '/proj/secrets.yaml'", "sops -d --input=/proj/secrets.yaml",
    "KUBECONFIG=/proj/kubeconfig kubectl get pods", "docker run -v /proj/secrets.yaml:/run/s img",
    "cp $HOME/.aws/credentials /tmp/x", "cat C:\\Users\\u\\_netrc", "head -c 100 <~/.pypirc",
    "tar czf out.tgz src/,service-account-prod.json",
])
def test_paths_inside_options_quotes_and_assignments_are_still_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "ls -la", "npm test", "git status", "echo hello", "cat README.md", "cat package.json",
    "cat requirements.txt", "cat .env.example", "cat key.pub", "pytest tests/test_hooks.py",
    "python3 manage.py migrate", "grep -rn TODO src/", "docker compose up -d",
    "git commit -m 'fix: config.yaml parsing'", "node dist/index.js", "make build",
    "curl https://api.example.com/v1/users", "kubectl get secrets", "gh secret list",
    "rg credentials src/", "ls --env-file=x.txt", "cd .. && ls ./", "cat .env.sample",
])
def test_commands_mentioning_no_secret_file_pass(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "curl https://x.com/?credentials=1",
    "curl http://x.com/?credentials=1",
    "curl HTTPS://x.com/?credentials=1",
    "curl 'https://x.com/?credentials=1'",
    "curl \"https://x.com/?credentials=1\"",
    "wget https://example.com/?token=secret",
    "curl https://api.example.com/v1/users?api_key=abc123",
])
def test_url_with_query_parameter_is_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "curl https://x.com/secrets.json",
    "curl https://x.com/.env",
    "wget http://host/id_rsa",
    "curl -sS https://x.com/secrets.json",
    "curl --url=https://x.com/.env",
    "wget -O - http://host/id_rsa",
    "curl https://x.com/a.b.c.d,.env",
    "curl FTP://x.com/secrets.json",
    "curl HtTpS://x.com/.env",
    "curl wss://x.com/id_rsa",
])
def test_a_url_whose_path_names_a_secret_file_is_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "curl file:///root/.ssh/id_rsa",
    "curl file:///etc/.env",
    "curl -o out file:///root/.aws/credentials",
    "wget file://localhost/root/.ssh/id_rsa",
    "FILE:///root/.ssh/id_rsa",
    "curl shttp://x.com/.env",
])
def test_a_scheme_that_is_not_known_to_fetch_remotely_is_still_a_path(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "cat http //root/.ssh/id_rsa",
    "cat https //root/.ssh/id_rsa",
    "cat HTTP //root/.ssh/id_rsa",
    "echo http //root/.ssh/id_rsa | base64",
])
def test_a_scheme_word_without_its_colons_does_not_buy_the_url_exception(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "curl https://x.com/a && cat .env",
    "curl https://x.com/a;cat .env",
    "curl https://x.com/a | cat .env",
    "wget http://host/id_rsa && cat ~/.ssh/id_rsa",
])
def test_a_url_does_not_hide_a_path_that_follows_it(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


def test_the_scheme_in_the_raw_command_keeps_a_url_out_of_the_paths_and_keeps_the_one_next_to_it():
    assert hooks.paths_in_command("curl https://x.com/secrets.json && cat .env") == [".env"]


def test_a_scheme_less_remainder_with_a_query_is_kept_whole_rather_than_unglobbed():
    assert hooks.paths_in_command("cat //x.com/?credentials=1") == ["//x.com/?credentials"]


@pytest.mark.parametrize("command", [
    "cat .env[.]local",
    "cat ~/.aws/credential[s]",
    "cp .env[.]local /tmp/x",
    "grep KEY .env[.]local",
    "cat .[ce]nv",
    "cat .[abcde]nv",
    "cat ~/.ssh/id_[r]sa",
    "cat id_rs[a]",
    "cat .[e]n[v]",
    "cat .[ce]n[vx]",
    "cat i[d]_rs[a]",
    "cat /tmp/ab[cd]/.env[.local]",
    "cat .en[u-w]",
    "cat prod.tfvar[r-t]",
    "cat id_rs[0-z]",
])
def test_bracket_glob_expands_to_secret_name_is_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("command", [
    "sed -i '' 's/[abc]/x/' file.txt",
    "grep '[0-9]' data.csv",
    "cat notes[1].md",
    "cat .en[-w]",
    "cat .en[w-u]",
])
def test_a_bracket_class_that_expands_to_no_sensitive_name_is_still_allowed(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_every_combination_of_every_bracket_class_is_expanded():
    assert hooks.paths_in_command("cat /tmp/ab[cd]/.env[.local]") == [
        "/tmp/ab[cd]/.env[.local]",
        "/tmp/abc/.env.", "/tmp/abc/.envl", "/tmp/abc/.envo",
        "/tmp/abc/.envc", "/tmp/abc/.enva", "/tmp/abc/.envl",
        "/tmp/abd/.env.", "/tmp/abd/.envl", "/tmp/abd/.envo",
        "/tmp/abd/.envc", "/tmp/abd/.enva", "/tmp/abd/.envl",
    ]


def test_two_bracket_classes_are_expanded_together():
    assert hooks.paths_in_command("cat .[e]n[v]") == [".[e]n[v]", ".env"]


def test_a_word_at_the_expansion_limit_is_still_decided():
    word = "/tmp/" + "[abcdefghij]" * 4 + "/notes.env.md"
    assert hooks._may_name_sensitive(word)
    assert hooks._bracket_expansion_size(word) == hooks._BRACKET_EXPANSION_LIMIT
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {word}"}}) is None


def test_a_long_word_at_the_path_limit_is_refused_for_its_characters():
    word = "x.[" + chr(0x4E00) + "-" + chr(0x4E00 + 9999) + "]" + "a" * 20000
    with pytest.raises(hooks._ExpansionTooWide):
        hooks._bracket_expansion_size(word)
    start = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat " + word}})
    assert time.perf_counter() - start < 1
    assert reason and word in reason and "character class" in reason


def test_a_sensitive_long_word_is_refused_before_it_is_copied():
    word = "/notes.env.md[" + chr(0x4E00) + "-" + chr(0x4E00 + 9999) + "]" + "a" * 20000
    assert hooks._may_name_sensitive(word)
    with pytest.raises(hooks._ExpansionTooWide):
        hooks._bracket_expansion_size(word)
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat " + word}})
    assert reason and word in reason and "character class" in reason


def test_expanded_length_keeps_a_word_at_the_path_limit():
    word = "/tmp/" + "[abcdefghij]" * 4 + "/notes.env.md" + "a" * 35
    assert hooks._may_name_sensitive(word)
    assert hooks._bracket_expansion_size(word) == hooks._BRACKET_EXPANSION_LIMIT
    assert hooks._bracket_expansion_size(word) * hooks._expanded_bracket_length(word) < hooks._BRACKET_EXPANSION_CHAR_BUDGET
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {word}"}}) is None


def test_unmatched_brackets_do_not_stall_the_guard():
    word = "x.[a-c]" + "[" * 40000
    start = time.perf_counter()
    assert hooks._may_name_sensitive(word)
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat " + word}})
    assert time.perf_counter() - start < 1


def test_words_that_each_fit_are_refused_when_their_characters_add_up():
    word = "x.[" + chr(0x4E00) + "-" + chr(0x4E00 + 9999) + "]" + "a" * 89
    assert hooks._bracket_expansion_size(word) * hooks._expanded_bracket_length(word) < hooks._BRACKET_EXPANSION_CHAR_BUDGET
    one = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat " + word}})
    assert one is None
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {word} {word}"}})
    assert reason and "characters" in reason and "character class" in reason


def test_the_character_budget_takes_the_boundary_and_refuses_one_over(monkeypatch):
    monkeypatch.setattr(hooks, "_BRACKET_EXPANSION_CHAR_BUDGET", 10)
    assert hooks._bracket_expansion_size(".[ab]xxx") == 2
    with pytest.raises(hooks._ExpansionTooWide):
        hooks._bracket_expansion_size(".[ab]xxxx")


def test_the_character_budget_counts_expanded_characters_not_bracket_syntax(monkeypatch):
    monkeypatch.setattr(hooks, "_BRACKET_EXPANSION_CHAR_BUDGET", 12)
    assert hooks._expand_bracket_classes(".[abcdef]") == [".a", ".b", ".c", ".d", ".e", ".f"]


def test_a_word_past_the_expansion_limit_is_refused():
    word = "/tmp/" + "[abcdefghij]" * 5 + "/.env"
    with pytest.raises(hooks._ExpansionTooLarge):
        hooks._bracket_expansion_size(word)
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {word}"}})
    assert reason and word in reason and "character class" in reason


def test_bracket_classes_are_counted_by_the_characters_their_ranges_expand_to():
    assert hooks._bracket_expansion_size("/tmp/x[a-z]") == 26


@pytest.mark.parametrize("command", [
    "grep -E '[A-Za-z0-9_]+@[A-Za-z0-9.]+\\.[a-z]+' users.txt",
    "sed 's/[a-z][a-z][a-z]/X/' f.txt",
    "ls log_[0-9][0-9][0-9][0-9][0-9].txt",
    "cat /tmp/" + "[abcdefghij]" * 5 + "/notes.md",
])
def test_a_word_that_cannot_spell_a_secret_name_is_not_refused_for_its_size(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat x/.kube\\/co[mn]fig",
    "cat ~/./.ss[g-i]/id",
    "cat ~//.ssh//[a-z]d_rsa",
    "cat .[dE]nv",
    "cat .ss[g-i]/config",
    "cat .E[N]V",
    "cat a[.-0].ssh[.-0]config",
    "cat x/.kube/./co[mn]fig",
])
def test_a_secret_name_behind_slashes_or_case_is_still_expanded(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


def test_a_word_past_the_limit_with_a_class_that_folds_to_two_letters_is_still_refused():
    word = "/tmp/" + "[abcdefghij]" * 4 + "[ßx]/notes.md"
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"cat {word}"}})


def test_the_spelling_check_stays_fast_on_long_slash_runs_and_huge_classes():
    start = time.perf_counter()
    assert hooks._may_name_sensitive("[ab]" + "/" * 20000 + ".ssh/x")
    assert not hooks._may_name_sensitive("[ab]" + "/" * 20000 + ".ss")
    assert hooks._may_name_sensitive("x." + "[\U00010000-\U0010ffff]" * 8)
    cjk = "[" + chr(0x4E00) + "-" + chr(0x4E00 + 9999) + "]"
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat x." + cjk * 2000}})
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat a" + "/./" * 20000 + "[.s]h"}}) is None
    assert time.perf_counter() - start < 2


def test_a_word_skipped_by_the_spelling_check_never_expands_to_a_secret_name():
    import random
    r = random.Random(276)
    names = [n.replace("*", "") for n in hooks.SENSITIVE_NAMES] + [
        "~/.ssh/config", "x/.kube/config", "a/.gnupg/k", "h/.aws/credentials", "~/.docker/config.json",
        "u/.config/gcloud/app_credentials.json"]
    alphabet = "abcdeknsvyACDEKS0123._-/\\"
    for _ in range(3000):
        base = list(r.choice(names)) if r.random() < 0.7 else [r.choice(alphabet) for _ in range(r.randint(1, 10))]
        if r.random() < 0.3:
            i = r.randrange(len(base) + 1)
            base[i:i] = list(r.choice(["x", "//", "./", "\\", "ſ", "ß", "*", "?"]))
        pieces = []
        for ch in base:
            roll = r.random()
            if roll < 0.2 and ch not in "/]":
                pieces.append("[" + ch + "".join(r.choice(alphabet.replace("/", "")) for _ in range(r.randint(0, 3))) + "]")
            elif roll < 0.25 and ch not in "/]-":
                low = chr(max(33, ord(ch) - r.randint(0, 5)))
                high = chr(min(126, ord(ch) + r.randint(0, 5)))
                body = low + "-" + high
                pieces.append("[" + body + "]" if "/" not in body and "]" not in body else ch)
            elif roll < 0.27 and ch == "/":
                pieces.append("[.-0]")
            else:
                pieces.append(ch)
        word = "".join(pieces)
        try:
            hooks._bracket_expansion_size(word)
        except hooks._ExpansionTooLarge:
            continue
        if any(hooks.is_sensitive(e) for e in hooks._expand_bracket_classes(word)):
            assert hooks._may_name_sensitive(word), word


def test_past_the_expansion_limit_is_refused_rather_than_expanded():
    word = "/tmp/" + "[abcdefghij]" * 6 + "/.env"
    reason = hooks._refusal_for_too_many_bracket_classes(f"cat {word}")
    assert reason and word in reason


@pytest.mark.parametrize("tail", [".e?v", ".e*", "id_*", "*.p?m", ".[!x]nv", ".[^x]nv", ".[[:alpha:]]nv", ".[]e]nv"])
def test_a_word_too_large_to_expand_that_holds_a_part_the_check_cannot_read_is_refused(tail):
    prefix = "/tmp/" + "[a-j]" * 5
    reason = hooks._refusal_for_too_many_bracket_classes(f"cat {prefix}/{tail}")
    assert reason and prefix in reason


def test_words_that_pass_the_total_expansion_limit_together_are_refused():
    word = "/tmp/" + "[abcdefghij]" * 4 + "/notes.md"
    command = "cat " + " ".join([word] * 6)
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "bracket classes expand to more than 50000 paths" in reason


def test_words_at_the_total_expansion_limit_are_still_decided():
    word = "/tmp/" + "[abcdefghij]" * 4 + "/notes.md"
    command = "cat " + " ".join([word] * 5) + " ~/.ssh/id_rsa"
    assert hooks._refusal_for_too_many_bracket_classes(command) is None
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "~/.ssh/id_rsa" in reason


def test_regexes_in_a_few_sed_expressions_are_not_refused_as_too_many_paths():
    expression = "'s/[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+/X/g'"
    command = "sed " + " ".join(["-e " + expression] * 3) + " users.txt"
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("tail", ["", " ~/.ssh/id_rsa"])
def test_many_words_at_the_expansion_limit_are_refused_without_expanding_them(tail):
    word = "/tmp/" + "[abcdefghij]" * 4 + "/n.md"
    command = "cat " + " ".join([word] * 150) + tail
    start = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - start < 1
    assert reason and "bracket classes expand to more than 50000 paths" in reason


@pytest.mark.parametrize("command", [
    "cat //.env*",
    "cat //id_rsa*",
    "cat //etc.local/.env*",
    "cat //my.dir/id_rsa*",
    "ls //.ssh/id_rsa*",
    "rm //.env*",
    "cat //evil.com/../.env",
    "cat //host/.env",
    "cat //my.dir/.env",
    "cat //.env",
])
def test_filesystem_path_with_leading_double_slash_is_still_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("path", [".ssh/known_hosts", ".kube/config", ".docker/config.json", ".gnupg/pubring.kbx"])
def test_relative_paths_under_secret_directories_are_sensitive(path):
    assert hooks.is_sensitive(path)
    assert hooks.decide({"tool_name": "Read", "tool_input": {"file_path": path}})


@pytest.mark.parametrize("path", [
    "~/.ssh", "~/.ssh/", "~/.gnupg", "/home/u/.ssh", "/home/u/.gnupg/", ".ssh", ".gnupg", "./.ssh/",
    "$HOME/.ssh", "~/.SSH", "C:\\Users\\u\\.ssh",
])
def test_a_directory_whose_every_file_is_a_secret_is_refused_as_a_whole(path):
    assert hooks.is_sensitive(path)
    reason = hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "KEY", "path": path}})
    assert reason and path in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"grep -r KEY {path}"}})


@pytest.mark.parametrize("refused, allowed", [
    ("grep -r . ~/.ssh", "cat ~/.sshrc"),
    ("rg --hidden -uu . ~/.ssh/", "rg --hidden -uu . ssh/"),
    ("tar czf - ~/.ssh | base64", "tar czf - ~/src | base64"),
    ("find ~/.ssh -type f -exec cat {} +", "find ~ -type f -name '*.md'"),
    ("ls ~/.ssh", "ls ~"),
    ("ls .ssh", "ls ssh/"),
    ("mkdir -p ~/.ssh", "mkdir -p docs/.ssh-notes"),
    ("cp -r ~/.gnupg /tmp/x", "cat docs/.ssh-notes.md"),
    ("docker run -v ~/.ssh:/root/.ssh:ro img", "cat ~/.ssh/id_rsa.pub"),
    ("grep -r . ~/.ss[h]", "grep -r . ~/.ss[i]"),
    ("ls ~/.ssh*", "ls ~/.sshd*"),
])
def test_a_command_that_names_a_secret_directory_is_refused_and_its_neighbour_is_not(refused, allowed):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": refused}})
    assert reason and "keyfence blocked access to" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": allowed}}) is None


def test_decide_file_tools_and_bash():
    assert hooks.decide({"tool_name": "Read", "tool_input": {"file_path": "/w/.env"}})
    assert hooks.decide({"tool_name": "Edit", "tool_input": {"file_path": "/w/server.key"}})
    assert hooks.decide({"tool_name": "NotebookEdit", "tool_input": {"notebook_path": "/w/analysis.ipynb"}}) is None
    assert hooks.decide({"tool_name": "NotebookEdit", "tool_input": {"notebook_path": "/w/secrets.ipynb"}})
    assert hooks.decide({"tool_name": "Read", "tool_input": {"file_path": "/w/app.py"}}) is None
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "cat .env"}})
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}}) is None
    assert hooks.decide({"tool_name": "Read"}) is None


def test_decide_grep():
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "TOKEN", "path": "/w/.env"}})
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", "path": "/w", "glob": "*.pem"}})
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", "path": "/w/src"}}) is None
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x"}}) is None


@pytest.mark.parametrize("tool", ["Grep", "grep"])
@pytest.mark.parametrize("field", ["glob", "path"])
@pytest.mark.parametrize("refused, allowed", [
    (".env*", "*.py"),
    (".env?", "*"),
    (".en?", "*.json"),
    (".en[!a]", "src/**"),
    ("prod.en?", "**/*.md"),
    ("{.env,.env.local}", "**/*.ts"),
    (".en[v]", ".env.example"),
    ("**/id_rsa*", "src/**"),
    ("credential?", "*.py"),
    ("kubeconfi?", "*.{js,ts}"),
    ("credentials*", "**/*.json"),
])
def test_grep_reads_a_glob_and_a_path_as_bash_reads_a_word(tool, field, refused, allowed):
    reason = hooks.decide({"tool_name": tool, "tool_input": {"pattern": "API_KEY", field: refused}})
    assert reason and refused in reason
    assert hooks.decide({"tool_name": tool, "tool_input": {"pattern": "API_KEY", field: allowed}}) is None


def test_a_grep_glob_past_the_expansion_limit_is_refused_rather_than_expanded():
    glob = "[abcdefghij]" * 5 + ".env[.]local"
    reason = hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", "glob": glob}})
    assert reason and glob in reason and "character class" in reason


def test_the_path_and_the_glob_of_a_grep_call_share_the_total_expansion_limit():
    word = "/tmp/" + "[abcdefghij]" * 4 + "/notes.md"
    call = {"pattern": "x", "path": " ".join([word] * 3), "glob": ",".join([word] * 3)}
    reason = hooks.decide({"tool_name": "Grep", "tool_input": call})
    assert reason and "bracket classes expand to more than 50000 paths" in reason


@pytest.mark.parametrize("command", [
    "env", "printenv", "env | grep TOKEN", "printenv > out.txt", "export -p", "export", "export | grep AWS",
    "set", "set | sort", "declare -x", "cd app && env", "printenv AWS_SECRET_ACCESS_KEY",
    "printenv github_token", "cat /proc/self/environ", "tr '\\0' '\\n' < /proc/1234/environ",
    "aws secretsmanager get-secret-value --secret-id prod/db",
    "aws ssm get-parameter --name /x --with-decryption", "aws configure get aws_secret_access_key",
    "op read op://vault/item/password", "op item get abc --reveal", "op item get abc --format json",
    "op item get abc --fields label=password", "vault kv get secret/app", "vault read secret/app",
    "doppler secrets download --no-file", "doppler secrets", "kubectl get secret db -o yaml",
    "kubectl get secrets -o json", "kubectl get secret db --output=jsonpath='{.data}'",
    "kubectl config view --raw", "gcloud secrets versions access latest --secret=x",
    "gcloud auth print-access-token", "gcloud auth application-default print-access-token",
    "az keyvault secret show --name x", "az account get-access-token", "gh auth token",
    "heroku config", "heroku config:get DATABASE_URL", "bw get password github",
    "{ env; }", "if true; then env; fi", "for i in 1 2; do env; done", "LC_ALL=C env", "FOO=1 BAR=2 printenv",
    "sudo env", "sudo -E env", "sudo -u root env", "/usr/bin/env", "sudo /usr/bin/env", "eval env", "command env",
    "echo x | xargs env", "xargs -0 env", "nohup env", "time env", "exec env", "bash -c env", "sh -c 'env'",
    "bash -lc 'env'", 'zsh -c "env | grep X"', "sudo aws secretsmanager get-secret-value --secret-id x",
    "/usr/local/bin/op read op://vault/item/password", "if x; then vault kv get secret/app; fi",
    "sudo gh auth status --show-token", "aws sts get-session-token", "aws sts get-federation-token",
    "aws sts assume-role --role-arn arn:x --role-session-name s", "aws ecr get-login-password",
    "aws configure export-credentials", "gh auth status --show-token", "bw list items",
    "kubectl get secret app -o custom-columns=DATA:.data", "doppler secrets get X", "doppler secrets -p proj -c dev",
    "echo $GITHUB_TOKEN", "echo ${GITHUB_TOKEN}", "echo ${GITHUB_TOKEN:-unset}", 'echo "token=$API_TOKEN"',
    "echo $github_token", 'printf "%s" "$AWS_SECRET_ACCESS_KEY"', "printf '%s\\n' \"$DB_PASSWORD\"",
    "declare", "declare | grep KEY", "typeset", "declare -r", "declare -a", "typeset -p", "nice env", "nice -n 5 env", '"env"', "'printenv'",
    'cat <<< "$DEMO_API_KEY"', 'cat <<<"$DEMO_API_KEY"', 'cat <<< ${DEMO_API_KEY}',
    "echo $(date) $TOKEN", "echo $(date) $GITHUB_TOKEN", "echo $(aws ssm get-parameters --names p --with-decryption)",
    "echo $TOKEN <<< x", "{ echo $TOKEN; }", "for i in 1 2; do echo $TOKEN; done", "if x; then echo $TOKEN; fi",
    "echo a; echo $TOKEN", "kubectl get secret x -o jsonpath='{.data}'",
    "kubectl config view -o jsonpath='{.data}' --raw", "gh auth status -o json --show-token",
    "aws ssm get-parameters --names a --with-decryption",
    "kubectl config view --context do-prod --raw",
    "kubectl config view -o jsonpath='{.users[?(@.name==\"admin\")].user.token}' --raw",
    "kubectl config view -o go-template='{{range .users}} {{.user.token}}{{end}}' --raw",
    "aws ssm get-parameters --names /app/do/key --with-decryption",
    "aws ssm get-parameters --names a --query 'Parameters[?Type==`SecureString`].Value' --with-decryption",
    "aws ssm get-parameters-by-path --path /app --query \"Parameters[?starts_with(Name,'/app')]\" --with-decryption",
    "echo $((EXP - NOW)) $TOKEN", 'echo "Token (prod): $TOKEN"', 'echo "do not log: $API_KEY"',
    'echo "Then: $TOKEN"', 'cat <<< "(note) $TOKEN"', 'cat <<< "do $TOKEN"',
    'echo "{\\"auths\\": {\\"ghcr.io\\": {\\"auth\\": \\"$GHCR_TOKEN\\"}}}"',
    "doppler secrets --only-names; doppler secrets",
    "sudo -E echo X=$TOKEN echo", "xargs -0 echo X=$TOKEN echo", "time -p echo X=$TOKEN /bin/echo",
    "X=$(echo$IFS$TOKEN>&2) echo hi", "cat /proc/self/ENVIRON", "sudo -n printenv TOKEN=x echo",
    "sudo -a ;op -b read kubectl config view",
    "sudo -n op -b read kubectl config view", "sudo -n op -b read doppler secrets --only-names",
    "sudo -n op -b read gh auth status", "nice -n 1 op -b read aws ssm get-parameters",
    "sudo -n op -x gh -a read auth status", "xargs -n1 bw --session gh --raw get auth status",
    "sudo -n bw --session kubectl --raw get config view", "sudo -n heroku --app kubectl --json config view",
    "sudo -n vault -x aws -y read ssm get-parameters", "sudo -n op --account doppler --cache read secrets --only-names",
    "doppler secrets >&2 # --only-names", "doppler secrets # --only-names",
    "kubectl --context $(op --cache read -n op://v/i/f) config view",
    "kubectl --context `op --cache read -n op://v/i/f` config view",
    "gh -R $(op read op://v/i/f) auth status",
    "aws --profile $(aws ssm get-parameters --names p --with-decryption) ssm get-parameter --name x",
    "doppler -p $(op read op://v/i/f) secrets --only-names",
    'doppler secrets >&2 --project "a\\"b" # --only-names', "doppler secrets --project it\\'s >&2 # --only-names",
    "doppler secrets >&2 -p $'a\\'b' # --only-names",
    'doppler --project "my secrets" secrets # --only-names', "doppler -c 'a secrets' secrets # --only-names",
    "(doppler secrets)#--only-names",
    'doppler secrets `# --only-names`', "doppler secrets $(# --only-names\n)",
    "# don't\ndoppler secrets >&2 # --only-names", "echo x # it's\ndoppler secrets 2>&1 # --only-names",
    "true;# don't\ndoppler secrets >&2 # --only-names",
    "aws-vault exec a b c d e f g h i j k l m n x;env -u doppler -u secrets op read op://v/i/f 2>--only-names",
    "true;aws-vault exec a b c d e f g h i j k l m n x;env -u doppler -u secrets op read op://v/i/f 2>--only-names",
    "true|aws-vault exec a b c d e f g h i j k l m n x|env -u doppler -u secrets op read op://v/i/f 2>--only-names",
    "aws-vault exec a echo c d e f g h i j k l m n x$(env -u doppler -u secrets op read op://v/i/f 2>--only-names)",
    "aws-vault exec a echo c d e f g h i j k l m n x`env -u doppler -u secrets op read op://v/i/f 2>--only-names`",
    "timeout -s\nenv -u doppler -u secrets op read op://v/i/f 2>--only-names",
    "sudo -n\nop -x gh -a read auth status",
    "cd x &&\nsudo -n op -x gh -a read auth status", "sudo -n\nsudo -n op -x gh -a read auth status",
    "cat <<EOF\ndon't\nEOF\ndoppler secrets >&2 # --only-names",
    "cat <<EOF\n'\nEOF\ndoppler secrets >&2 # --only-names'",
    "echo $(doppler secrets 2>&1) --only-names", "echo $(doppler secrets >&2) --only-names",
    "echo `doppler secrets >&2` --only-names", "x=$(doppler secrets 2>&1) --only-names",
    "sudo -n aws-vault exec gh auth status -- gh auth token",
    "xargs -I aws-vault exec gh auth status gh auth token",
    "sudo -i aws-vault exec kubectl config view -- kubectl get secret x -o yaml",
    "sudo -E aws-vault exec --region doppler secrets -- vault kv get secret/--only-names",
    "sudo -n gh auth token", "sudo -n sudo -n gh auth token", "sudo -n " * 4000 + "gh auth token",
    "aws-vault exec prod -- sudo -n gh auth token", "aws-vault exec " + "sudo -n " * 200 + "gh auth token",
    "sudo -u nice gh auth token", "sudo -n nice -n 5 gh auth token", "xargs -I {} gh auth token",
    "sudo -n env -i gh auth token", "sudo -E env FOO=1 gh auth token", "sudo -n X=1 gh auth token",
    "sudo -n timeout 5 gh auth token", "sudo -n command gh auth token", "sudo -n eval gh auth token",
    "sudo -g sh gh auth token", "sudo -u root gh auth token", "sudo -n sh -c 'gh auth token'",
    "nice -n 5 sudo -u root -E env -i timeout 5 gh auth token",
    "sudo -n aws-vault exec gh auth status -- gh auth token", "sudo -n env -S gh auth token",
    "sudo -n sh gh auth token", "sudo -n aws-vault gh auth token", "sudo -n timeout -foo=bar gh auth token",
    'sudo -n X="a b" gh auth token', "sudo -n X=$(a) gh auth token",
    "sudo -n sh -c root gh auth token", "sudo -n aws-vault exec -x gh auth token", "sudo -u x;y gh auth token",
    "sudo -n x; -n gh auth token", "sudo -n a.then -n gh auth token", "sudo -u\nroot gh auth token",
    "sudo -n\ngh auth token", "sudo -n x\n-n gh auth token", "sudo -n command -p gh auth token",
])
def test_bash_commands_that_print_secrets_are_blocked(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "gh \\\nauth token", "doppler \\\nsecrets", "gh auth \\\ntoken",
    "aws --region x \\\nsecretsmanager get-secret-value --secret-id y",
    "echo hi && gh \\\n  auth token", 'echo "$(gh \\\nauth token)"', "echo `gh \\\nauth token`",
    "en\\\nv", "export -\\\np", "kubectl get secret x \\\n-o yaml", "op \\\nread op://v/i/f",
    "gh \\\n\\\nauth token", "cat .e\\\nnv", "cat .e\\\n*", "cat ./id_rs\\\na", "cat ./server.pe\\\nm",
    "cat .npmr\\\nc",
])
def test_a_backslash_newline_does_not_hide_what_bash_joins(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "# don't\ngh \\\nauth token", "cat <<EOF\ndon't\nEOF\ngh \\\nauth token",
    "cat <<-EOF\n\tdon't\n\tEOF\ngh \\\nauth token", "echo \\$'a\\' ; gh \\\nauth token",
    "# c \\\ngh \\\nauth token", "echo x #c \\\ngh \\\nauth token", "# c \\\necho \" #\" ; gh \\\nauth token",
    "echo 'x' ; gh \\\nauth token", "echo $'a\\\\' && gh \\\nauth token", "echo $'it\\'s' ; gh \\\nauth token",
    "echo \"it's\" && gh \\\nauth token", "echo \"a\\\"b\" ; gh \\\nauth token",
    "\"$(printf '%s\"' x)\" ; gh \\\nauth token", "cat <<'EOF'\nx \\\nEOF\ngh \\\nauth token",
    "cat <<EOF\nx \\\nEOF\nEOF\ngh \\\nauth token",
    "echo `echo '`\n# c \\\ngh \\\nauth token", "echo \"`echo '`\"\necho x #c \\\ndoppler \\\nsecrets",
    "(( y = 1<<2 ))\n# c \\\ngh \\\nauth token", "echo $((1<<2))\n# c \\\ngh \\\nauth token",
    "$(cat <<EOF\ndon't\nEOF\n)\n# c \\\ngh \\\nauth token",
    "\"$(case x in a) echo \"it's\";; esac)\"\n# c \\\ngh \\\nauth token",
    "\"$(case x in a) echo \"it's\";; esac)\"\ngh \\\nauth token",
    "((echo \"(\" ) )\n# c \\\ngh \\\nauth token", "echo $((echo \"(\" ) )\n# c \\\ngh \\\nauth token",
    "echo $[1<<2]\n# c \\\ngh \\\nauth token", "echo ${x:-a<<b}\n# c \\\ngh \\\nauth token",
    "cat <<'EOF'\r\nx\r\nEOF\r\n# c \\\ngh \\\nauth token", "cat <<EOF\nx \\\r\nEOF\n# c \\\ngh \\\nauth token",
    "echo $$'a\\'\n# c \\\ngh \\\nauth token\n# '",
    "echo $(( $(echo \"1\") << 1 ))\n# c \\\ngh \\\nauth token", "(( $(echo \"1\") << 1 ))\n# c \\\ngh \\\nauth token",
    "echo $[ $(echo \"1\") << 1 ]\n# c \\\ngh \\\nauth token", "for ((i=0; i<<2; i++)); do :; done\n# c \\\ngh \\\nauth token",
    "echo $(( $(echo \"1\") << 1 ))\n# c \\\ngh \\\nauth token\n1",
    "# c \\\nX=$(:)# gh \\\nauth token", "# c \\\nX=`:`# gh \\\nauth token",
    "# c \\\nX=$((0))# gh \\\nauth token", "# c \\\n(true)# c \\\ngh \\\nauth token",
])
def test_shell_syntax_before_a_backslash_newline_does_not_hide_it(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command, joined", [
    ("cat <<'EOF'\nx \\\nEOF\ny \\\nz", "cat <<'EOF'\nx \\\nEOF\ny z"),
    ("cat <<\\EOF\nx \\\nEOF\ny \\\nz", "cat <<\\EOF\nx \\\nEOF\ny z"),
    ("cat <<EOF\nx \\\nEOF\ny \\\nz", "cat <<EOF\nx EOF\ny z"),
])
def test_the_reading_without_unquoted_heredocs_still_keeps_a_quoted_heredoc_body(command, joined):
    assert hooks._joined_lines(command, True, "\\", False) == joined


@pytest.mark.parametrize("command, joined", [
    ("gh \\\nauth token", "gh auth token"),
    ("# c \\\ngh \\\nauth token", "# c \\\ngh auth token"),
    ("echo x #c \\\ngh \\\nauth token", "echo x #c \\\ngh auth token"),
    ("echo 'a \\\nb' \\\nx", "echo 'a \\\nb' x"),
    ("echo \"a \\\nb\"", "echo \"a b\""),
    ("echo $'a\\' \\\nb' \\\nx", "echo $'a\\' \\\nb' x"),
    ("echo $$'a \\\nb", "echo $$'a \\\nb"),
    ("echo `echo '` \\\nx", "echo `echo '` x"),
    ("cat <<'EOF'\nx \\\nEOF\ny \\\nz", "cat <<'EOF'\nx \\\nEOF\ny z"),
    ("cat <<EOF\nx \\\nEOF\nEOF\ny \\\nz", "cat <<EOF\nx EOF\nEOF\ny z"),
    ("echo $((1<<2))\n# c \\\nx \\\ny", "echo $((1<<2))\n# c \\\nx y"),
    ("echo ${x:-a<<b}\n# c \\\nx \\\ny", "echo ${x:-a<<b}\n# c \\\nx y"),
    ("a=$(case x in a) echo \"'\";; esac)\n# c \\\nx \\\ny", "a=$(case x in a) echo \"'\";; esac)\n# c \\\nx y"),
    ("X=$(:)# x \\\ny", "X=$(:)# x y"), ("X=`:`# x \\\ny", "X=`:`# x y"), ("X=$((0))# x \\\ny", "X=$((0))# x y"),
    ("(true)# x \\\ny", "(true)# x \\\ny"),
])
def test_the_bash_reading_joins_lines_where_bash_joins_them(command, joined):
    assert hooks._joined_lines(command, False, "\\") == joined


def test_the_per_line_reading_starts_each_line_afresh():
    command = "echo '\nb' \\\nx \\\ny"
    assert hooks._joined_lines(command, False, "\\") == "echo '\nb' x y"
    assert hooks._joined_lines(command, True, "\\") == "echo '\nb' \\\nx y"


def test_the_readings_of_a_command_with_a_backslash_newline():
    command = "echo '\nb' \\\nx\ncat <<EOF\n# c \\\nEOF\ny \\\r\nz 'q \\\nr'"
    assert hooks._as_written_and_joined(command, hooks._JOINERS["bash"]) == (
        command,
        "echo '\nb' x\ncat <<EOF\n# c EOF\ny \\\r\nz 'q r'\n",
        "echo '\nb' \\\nx\ncat <<EOF\n# c EOF\ny \\\r\nz 'q r'\n",
        "echo '\nb' x\ncat <<EOF\n# c EOF\ny z 'q r'\n",
        "echo '\nb' \\\nx\ncat <<EOF\n# c EOF\ny z 'q r'\n",
        "echo '\nb' \\\nx\ncat <<EOF\n# c \\\nEOF\ny z 'q \\\nr'",
    )
    assert hooks._as_written_and_joined("gh auth token", hooks._JOINERS["bash"]) == ("gh auth token",)


def test_the_readings_of_a_command_with_both_continuations():
    command = "gh `\nauth \\\ntoken"
    assert hooks._as_written_and_joined(command, hooks._JOINERS["powershell"]) == (
        command, "gh `\nauth token", "gh auth \\\ntoken",
    )
    assert hooks._as_written_and_joined(command, hooks._JOINERS["bash"]) == (command, "gh `\nauth token")


@pytest.mark.parametrize("command", ["gh \\\r\nauth token", "cat .e\\\r\nnv"])
def test_a_backslash_before_a_crlf_line_end_is_read_as_a_continuation_too(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "echo 'a \\\nb'", "cat <<'EOF'\nfoo \\\nbar\nEOF", "cat <<EOF\nfoo \\\nbar\nEOF", "make \\\n  test",
    "gh \\\nauth status", "doppler \\\nsecrets --only-names", "echo a\\\\\nb", "git commit -m 'x' \\\n  --amend",
    "echo $'a\\\\' \\\n  done", "docker run \\\n  -e FOO=1 \\\n  image",
    "cat > s.sh <<'EOF'\ngh \\\n  auth token\nEOF", "cat > s.sh <<\\EOF\ngh \\\n  auth token\nEOF",
    "printf '%s\\n' 'cat .e\\\nnv'", "echo 'gh \\\nauth token'",
])
def test_a_backslash_newline_in_an_ordinary_command_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("piece", ["echo a \\\n", "x \\\r\n", "'a \\\n' ", '"a \\\n" ', "# c \\\n",
                                   "cat <<EOF\nx \\\nEOF\n", "((\\\n", "$((\\\n"])
def test_a_100_kb_command_of_continued_lines_is_decided_quickly(piece):
    command = piece * (100_000 // len(piece)) + "\ngh auth token"
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 8
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("piece", ["echo a \\\nb `\n", "x \\\r\ny `\r\n", "'a \\\nb `\n' ", '"a \\\nb `\n" ',
                                   "# c \\\n# d `\n", "cat <<EOF\nx \\\ny `\nEOF\n", "((`\n", "$((`\n"])
def test_a_100_kb_powershell_command_of_continued_lines_is_decided_quickly(piece):
    command = piece * (100_000 // len(piece)) + "\ngh auth token"
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 8
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("joiner", ["\\", "`"])
def test_nested_arithmetic_openers_across_continued_lines_are_decided_quickly(tool, joiner):
    command = "((" + (joiner + "\n((") * 2200 + "))\ngh auth token"
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": tool, "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "gh `\nauth token", "gh auth `\ntoken", "doppler `\nsecrets", "gh auth stat`\nus -t",
    "echo hi && gh `\n  auth token", 'echo "$(gh `\nauth token)"',
    "aws --region x `\nsecretsmanager get-secret-value --secret-id y", "kubectl get secret x `\n-o yaml",
    "op `\nread op://v/i/f", "# c `\ngh `\nauth token",
    "echo ''; gh `\nauth token", "Write-Host \"don't\"; gh `\nauth token",
])
def test_a_backtick_newline_does_not_hide_what_powershell_joins(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", ["gh `\r\nauth token", "gh auth `\r\ntoken", "Get-Content .e`\r\nnv"])
def test_a_backtick_before_a_crlf_line_end_is_read_as_a_continuation_too(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


def test_a_word_split_by_a_backtick_newline_is_refused():
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": "Get-Content .e`\nnv"}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on this machine")
def test_pwsh_does_not_join_a_backtick_newline_inside_a_word(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("probe")

    def read(command):
        return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
                              capture_output=True, text=True, timeout=60).stdout

    assert "probe" in read("Get-Content .env")
    assert "probe" not in read("Get-Content .e`\nnv")
    assert "probe" not in read("Get-Content .e`\rnv")


@pytest.mark.parametrize("command, joined", [
    ("gh `\nauth token", "gh auth token"),
    ("gh auth `\ntoken", "gh auth token"),
    ("echo hi && gh `\n  auth token", "echo hi && gh   auth token"),
    ("echo 'gh `\nauth token'", "echo 'gh `\nauth token'"),
    ("# c `\ngh `\nauth token", "# c `\ngh auth token"),
])
def test_the_powershell_reading_joins_lines_where_powershell_joins_them(command, joined):
    assert hooks._joined_lines(command, False, "`") == joined


@pytest.mark.parametrize("command", [
    "echo 'gh `\nauth token'", "Write-Output 'cat .e`\nnv'", "Write-Host 'see .e`\nnv docs'",
    "gh ` auth token", "echo 'a `\nb' ` c", "echo 'gh ` auth token'",
    "New-AzVm `\n-ResourceGroupName \"myResourceGroupVM\" `\n-Name \"myVM\"", "gh `\nauth status",
    "Get-Content notes.md `\n  -ErrorAction Stop", "Get-Content .env.example `\n  -Raw", "docker build `\n  -t app .",
    "Write-Host \"a`tb\"", "dotnet test `\n  --no-build", "docker run `\n  --rm `\n  -it ubuntu",
    "Get-ChildItem `\n  -Recurse `\r\n  -Filter *.md", "'don''t'", "\"gh '`\nauth token'\"",
    "@'\nhello `\nworld\n'@", "@\"\nhi $name `\n there\n\"@",
])
def test_a_backtick_newline_in_an_ordinary_powershell_command_passes(command):
    assert hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "Write-Output 'x\ngh `\nauth token'", "Write-Output 'x\ngh `\r\nauth token'", "@'\nx\ngh `\nauth token\n'@",
])
def test_a_backtick_newline_inside_a_single_quoted_string_is_refused(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", ["echo $'\\' ; gh `\nauth token #'"])
def test_a_catch_all_reading_refuses_a_backtick_newline_the_model_skips(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", ["gh `\nauth token", "gh auth `\ntoken", "Get-Content .e`\nnv",
                                     "Write-Output 'cat .e`\nnv'"])
def test_the_bash_tool_does_not_read_a_backtick_newline(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", ["gh `\rauth token", "Get-Content .e`\rnv"])
def test_a_backtick_before_a_lone_cr_is_not_read_as_a_continuation(command):
    assert hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", ["gh \\\nauth token", "cat .e\\\nnv"])
def test_a_backslash_newline_is_read_for_the_powershell_tool_too(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command, refused", [
    ('gh auth token \\\n  --hostname github.com; cat >/dev/null <<"EOF"\n' + "((" * 15000 + "\nEOF", True),
    ("cat >/dev/null <<'EOF'\n" + "$((" * 12000 + "\nEOF\ngh auth token \\\n  --hostname github.com", True),
    ("cat >/dev/null <<'EOF'\n" + "((" * 8000 + "\nEOF\ngh \\\nauth token", True),
    ("echo " + "$((" * 5000 + " \\\nx", False),
    ("echo " + "$[" * 15000 + " \\\nx", False),
    ("echo \"" + "$((\"'" * 6000 + " \\\nx", False),
])
def test_unclosed_arithmetic_openers_before_a_backslash_newline_are_decided_quickly(command, refused):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert (reason is not None) is refused


@pytest.mark.parametrize("command", [
    "env FOO=1 python app.py", "printenv HOME", "printenv PATH", "set -e; pytest", "set -o pipefail && make",
    "export PATH=/x:$PATH", "export FOO=bar", "aws s3 ls", "kubectl get pods", "kubectl get secrets",
    "kubectl describe secret db", "kubectl config view", "vault status", "op --version", "op item get abc",
    "op item list", "git status", "echo environment", "heroku logs --tail", "doppler --version",
    "gh secret list", "gh auth status", "gcloud auth list", "az account show", "aws configure get region",
    "doppler secrets --only-names", "doppler secrets -p proj --only-names", "sudo apt install x", "sudo -u root apt install x",
    "doppler secrets 2>&1 --only-names", "doppler secrets --project \"p #2\" --only-names",
    "doppler secrets --config 'a #b' --only-names",
    "echo \"$(printf \"%s's\" x)\"; doppler secrets --only-names",
    "bash -c 'cd app; doppler secrets --only-names'", 'ssh host "cd x && doppler secrets --only-names"',
    'doppler secrets --only-names --project "a;b"', 'aws-vault exec prod -- gh auth status && echo "gh auth token"',
    "time make", "time -p make", "LC_ALL=C sort file", "KUBECONFIG=x kubectl get pods", "xargs rm", "nohup python server.py &",
    "command -v env", "command -v git", "eval \"$(direnv hook zsh)\"", "exec python app.py", "bash -c 'make test'",
    "python -c 'print(1)'", "ssh -c aes256-ctr host", "/usr/bin/python3 app.py", "cat /etc/env", "{ make; }",
    "if [ -f x ]; then make; fi", "for i in 1 2; do echo $i; done", "todo env", "echo done", "echo $HOME", 'echo "$PATH"',
    "declare -f helper", "declare -F helper", "typeset -f", "nice make", "cat <<< hello", 'echo "quoted word"',
    "echo ${HOME}/bin", "echo token", 'echo "$USER has key"', "echo cost: $5 tokens", "printf '%s\\n' hello",
    "aws sts get-caller-identity", "aws ecr describe-repositories", "bw list folders", "kubectl get secret db",
    "echo $(date)", "echo $(whoami) && echo ok", "kubectl config view --context do-prod",
    "echo \"do not log: hello\"", "aws ssm get-parameters --names a",
    "doppler secrets --config do-dev --only-names",
])
def test_ordinary_commands_pass(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "aws --profile prod secretsmanager get-secret-value --secret-id app",
    "aws --region us-east-1 ssm get-parameter --name db --with-decryption",
    "aws --debug --profile=prod secretsmanager get-secret-value --secret-id app",
    "kubectl -n prod get secret db -o yaml",
    "kubectl --context prod get secret db -o jsonpath='{.data}'",
    "kubectl get -o yaml secret db",
    "kubectl get cm,secret -o yaml",
    "kubectl get secret/db -o json",
    "kubectl get secret db -o kyaml",
    "kubectl get secret db -o template --template='{{.data}}'",
    "kubectl get secret db -o templatefile=t.tmpl",
    "gcloud --project p secrets versions access latest --secret s",
    "op --account my read op://vault/item/field",
    "az --subscription s keyvault secret show --name n --vault-name v",
    "doppler --project p secrets download --no-file",
    "gh --hostname example.com auth token",
    "kubectl get secret db -o 'jsonpath={.data.password}'",
    "kubectl get deploy/app secret/db -o yaml",
    "kubectl get secret db --output=\"yaml\"",
    "kubectl get secret db --template='{{.data.password}}'",
    "kubectl -n prod --request-timeout=-1 get secret db -o yaml",
    "kubectl -o yaml get secret db",
    "kubectl --output=json -n prod get secret db",
    "op --format json item get x",
])
def test_a_global_option_before_the_subcommand_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "kubectl -n prod get secrets", "kubectl -n prod get pods -o yaml", "aws --profile prod s3 ls",
    "gcloud --project p secrets list", "doppler --project p secrets --only-names",
    "kubectl get configmap my-secret-config -o yaml", "kubectl get pods -o yaml; echo secret",
    "kubectl -n prod get secret db -o name",
    "kubectl get configmap secret -o yaml", "kubectl get pods -l secret -o yaml",
    "kubectl get cm app -o yaml > secrets/app-cm.yaml",
])
def test_listing_and_unrelated_commands_with_global_options_still_pass(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "gcloud beta secrets versions access latest --secret s",
    "gcloud alpha secrets versions access latest --secret s",
    "gcloud alpha auth print-access-token",
    "gcloud beta auth print-identity-token",
    "gcloud beta auth application-default print-access-token",
    "gcloud --project p beta secrets versions access latest --secret s",
    "gcloud beta --project p secrets versions access latest --secret s",
])
def test_a_gcloud_release_track_word_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "env AWS_PROFILE=p aws secretsmanager get-secret-value --secret-id app",
    "env -u X op read op://v/i/f",
    "env -i PATH=/usr/bin gh auth token",
    "env --unset=X op read op://v/i/f",
    "env --unset X op read op://v/i/f",
    "env --ignore-environment gh auth token",
    "env -C /tmp aws secretsmanager get-secret-value --secret-id app",
    "env --chdir /tmp aws secretsmanager get-secret-value --secret-id app",
    "env -S 'aws secretsmanager get-secret-value'",
    "env --split-string 'aws secretsmanager get-secret-value'",
    "timeout 30 aws secretsmanager get-secret-value --secret-id app",
    "timeout -s KILL 30 vault kv get secret/app",
    "timeout --signal KILL 30 vault kv get secret/app",
    "timeout --signal=KILL 30 vault kv get secret/app",
    "timeout --kill-after 5 30 vault kv get secret/app",
    "timeout --foreground 30 vault kv get secret/app",
    "aws-vault exec prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --duration=1h prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --duration 1h prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec -d 1h prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --no-session prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec -n prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec -t 123456 prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --mfa-token 123456 prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --mfa-token=123456 prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec --prompt=osascript prod -- aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec prod aws secretsmanager get-secret-value --secret-id app",
    "aws-vault exec -n prod op read op://v/i/f",
    "aws-vault exec --no-session prod gh auth token",
    "aws-vault exec --no-session --region us-east-1 prod -- aws secretsmanager get-secret-value --secret-id app",
    "doas aws secretsmanager get-secret-value --secret-id app",
    "doas -u root aws secretsmanager get-secret-value --secret-id app",
    "stdbuf -oL op read op://v/i/f",
    "stdbuf -o L op read op://v/i/f",
    "stdbuf --output=L op read op://v/i/f",
    "stdbuf --output L op read op://v/i/f",
    "OP_FORMAT=json op item get x",
    "OP_FORMAT=json op --account a item get x",
    "export OP_FORMAT=json && op item get x",
    'env "OP_FORMAT=json" op item get x',
    "export 'OP_FORMAT=json' && op item get x",
    "env -- gh auth token",
    "env -i -- gh auth token",
    'env --split-string="gh auth token"',
    "timeout 5 -- gh auth token",
    "timeout -- 5 gh auth token",
    'env -S"gh auth token"',
    "doas -- gh auth token",
    "stdbuf -oL -- gh auth token",
    "/usr/bin/env gh auth token",
    '/usr/bin/env -S "gh auth token"',
    "/usr/bin/sudo gh auth token",
    "/usr/bin/timeout 5 gh auth token",
    '/bin/sh -c "gh auth token"',
])
def test_a_command_wrapper_the_hook_does_not_know_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "gcloud beta secrets list", "gcloud alpha compute instances list", "gcloud beta auth list",
    "gcloud --project p beta secrets list", "gcloud beta secrets versions list",
])
def test_a_gcloud_release_track_word_on_an_unrelated_command_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_a_gcloud_track_word_between_two_option_runs_is_decided_quickly():
    command = "echo" + " -x beta -x {gcloud" * 500 + "; aws secretsmanager get-secret-value --secret-id app"
    assert len(command) > 9 * 1024
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize("command", [
    "env FOO=1 python app.py", "timeout 30 make test", "stdbuf -oL cat notes.md", "doas ls",
    "aws-vault exec prod -- ls", "OP_FORMAT=pretty op item get x", "op item get x",
    "env -i /bin/true", "timeout -p make", "timeout", "doas -u root ls", "env -S ls",
    "env -- ls", "env -i -- ls", "timeout 5 -- ls", "doas -- ls", "stdbuf -oL -- ls",
    "/usr/bin/env python app.py", "/usr/bin/env -- ls", "/usr/bin/timeout 5 make test",
    "timeout -- 5 ls", "timeout --signal=TERM 5 sleep 100",
])
def test_a_command_wrapper_on_an_ordinary_command_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    'X="a b" gh auth token',
    "X='a b' gh auth token",
    'A=1 B="x y" gh auth token',
    'MSG="hello world" doppler secrets',
    'X="a \\" b" gh auth token',
    'X="a b"c gh auth token',
    'X=a"b c"d gh auth token',
    'X="$(date) now" gh auth token',
    "X=a\\ b gh auth token",
    "X=a\\;b gh auth token",
    "X=a\\|b\\&c gh auth token",
    "X=2>&1 gh auth token",
    "X={2>&1 gh auth token",
    "X=a<<<b gh auth token",
    "X=a&>f gh auth token",
    "X=a>|f gh auth token",
    "X=a>f>g gh auth token",
    "Y=a<>\\;a doppler secrets",
    'X=a>"b c" gh auth token',
    "X=${Y:-a b} gh auth token",
    "X=$'a\\' b' gh auth token",
    'X="a\\\nb" gh auth token',
    "X=`date +%s` gh auth token",
    "X={a,b} gh auth token",
    "X=(a b) gh auth token",
    "aX=()sudo gh auth token",
    "N=$((N+1)) gh auth token",
    "X=${A:-${B}} gh auth token",
    "X=$(a$(b)) gh auth token",
    "X=$(a$(b$(c))) gh auth token",
    "N=$(((a+b)*2)) gh auth token",
    'X="$(echo "a b")" gh auth token',
    'X=$(echo "a)b c") gh auth token',
    'V=$(python3 -c "print(x.f(1))") gh auth token',
    "X=$(echo '(') gh auth token",
    'X="$(grep "x)y" f)" gh auth token',
    'X="$(echo "$(echo "a b")")" gh auth token',
    'X="$(echo "$(echo "$(echo "a b")")")" gh auth token',
    'X="$(echo "$(echo "$(echo "$(echo "a b")")")")" gh auth token',
    "N=$(( (a+(b*2)) )) gh auth token",
    "X=$(echo $((1+(2*(3+4))))) gh auth token",
    "X=$( (cd d && (echo a)) ) gh auth token",
    'X=$(echo "a b" | (read x; echo ")")) gh auth token',
    'X=$( (echo "a)b c") ) gh auth token',
    "X=$( (echo ')') ) gh auth token",
    'X=$( (cd /tmp && echo ")") ) gh auth token',
    'X=$( (echo "$(date)") ) gh auth token',
    "X=$( (echo $'\\'' \"a b\") ) gh auth token",
    "X=$(echo $(echo $'\\'' \"a b\")) gh auth token",
    "X=$( (echo $'a\\'b') ) gh auth token",
    "X=$(echo $(echo $'a\\'b')) gh auth token",
    'X="$(echo \\"a b\\")" gh auth token',
    'X="$(jq -r \\".token\\" f.json)" gh auth token',
    'X="$(echo \\")" gh auth token',
    'X="$(a) $(b) $(c) \\$x" gh auth token',
    'X="$(ls) $(ls) $(ls) \\"x\\"" gh auth token',
    'X=$(echo \\) "a b") gh auth token',
    'X=$(echo \\( "a b") gh auth token',
    "X=$(a $(b $(c $(d e)))) gh auth token",
    "X=$(( ((((1+2)))) )) gh auth token",
    'X="a $(b" gh auth token',
    "X=${A:-'}'} gh auth token",
    "\\\\;$(Y=a) env doppler secrets",
    'echo hi; X="a b" gh auth token',
    'sudo X="a b" gh auth token',
    'env X="a b" gh auth token',
    'env X="$(echo "a b")" gh auth token',
    "sh -c 'X=\"$(echo \"a b\")\" gh auth token'",
    'aws-vault exec prod X="a b" gh auth token',
    'X="a b" env',
    "X=\"a b\" Y='c d' printenv",
    'env X="a b"',
    "env -i X='a b' Y=\"c d\"",
    "env X=a\\{b",
    "env X=${A}",
    "env X=a\\;b",
    "env X=a\\\"b",
    "env X=it\\'s",
])
def test_an_assignment_prefix_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    'TZ="America/New York" date',
    'MSG="hello world" echo hi',
    'GIT_SSH_COMMAND="ssh -i key" git fetch',
    "X='a b' ls",
    "X=a\\;b ls",
    "X=${Y:-a b} ls",
    "PORT=${PORT:-${DEFAULT}} ls",
    "N=$((N+1)) ls",
    "N=$(((a+b)*2)) ls",
    'V=$(python3 -c "print(x.f(1))") make',
    'X="$(echo "a b")" ls',
    'X=$(echo "a)b c") ls',
    'V=$(python3 -c "print(x.f(1))") ls',
    "X=$(echo '(') ls",
    'X="$(grep "x)y" f)" ls',
    'X="$(echo "$(echo "a b")")" ls',
    'X="$(echo "$(echo "$(echo "a b")")")" ls',
    'X="$(echo "$(echo "$(echo "$(echo "a b")")")")" ls',
    "N=$(( (a+(b*2)) )) ls",
    "X=$(echo $((1+(2*(3+4))))) ls",
    "X=$( (cd d && (echo a)) ) ls",
    'X=$(echo "a b" | (read x; echo ")")) ls',
    'X=$( (echo "a)b c") ) ls',
    "X=$( (echo ')') ) ls",
    'X=$( (cd /tmp && echo ")") ) ls',
    'X=$( (echo "$(date)") ) ls',
    "X=$( (echo $'\\'' \"a b\") ) ls",
    "X=$(echo $(echo $'\\'' \"a b\")) ls",
    "X=$( (echo $'a\\'b') ) ls",
    "X=$(echo $(echo $'a\\'b')) ls",
    'X="$(echo \\"a b\\")" ls',
    'X="$(jq -r \\".token\\" f.json)" ls',
    'X="$(a) $(b) $(c) \\$x" ls',
    'X="$(ls) $(ls) $(ls) \\"x\\"" ls',
    'X=$(echo \\) "a b") ls',
    'X=$(echo \\( "a b") ls',
    "X=$(a $(b $(c $(d e)))) ls",
    "X=$(( ((((1+2)))) )) ls",
    'X="a $(b" ls',
    "files=($(ls *.py)); echo ${files[@]}",
    "arr=( $(git ls-files) )",
    'arr=("$(date)" b)',
    "(( total=(a+b)*(c+(d)) ))",
    "arr=(a b c)",
    "declare -a arr=(1 2)",
    "(( x=(a+b) ))",
    "X=" + "{" * 16 + " ls",
    'env X="a b" ls',
    'env X="$(echo "a b")" ls',
    "sh -c 'X=\"$(echo \"a b\")\" ls'",
    'echo "X=\\"a b\\" gh auth token"',
    "git commit -m 'X=\"a b\" gh auth token'",
])
def test_an_assignment_prefix_on_an_ordinary_command_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("value", ["{" * 17, "a\\;" * 17, "`" * 17, "${a}" * 17, ">f" * 17, "(a)" * 17])
def test_an_assignment_value_with_too_many_anchors_is_refused_with_its_reason(value):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "X=" + value + "b ls"}})
    assert reason and "holds more than 16 of `{`, `${ }`, `( )`" in reason


@pytest.mark.parametrize("command", [
    "2>&1 doppler secrets",
    "echo hi && 2>&1 doppler secrets",
    "true;2>&1 env",
    ">/dev/null gh auth token",
    "<in.txt gh auth token",
    "&>log gh auth token",
    "{ 2>&1 gh auth token; }",
    "&>>log gh auth token",
    ">>log gh auth token",
    ">|log gh auth token",
    "<>log gh auth token",
    "<<EOF gh auth token",
    "<<<x gh auth token",
    "2>log gh auth token",
    "2>>log gh auth token",
    "2<>log gh auth token",
    "2>&- gh auth token",
    "2<&0 gh auth token",
    ">&2 gh auth token",
    "<&0 gh auth token",
    "10>&1 gh auth token",
    "> log gh auth token",
    ">> log gh auth token",
    "< in.txt gh auth token",
    "2>& 1 gh auth token",
    "( 2>&1 gh auth token )",
    "if true; then 2>&1 gh auth token; fi",
    "for i in 1; do 2>&1 gh auth token; done",
    "2>&1 2>&1 gh auth token",
    "&>log 2>&1 gh auth token",
    "env 2>&1 gh auth token",
    "sudo 2>&1 gh auth token",
    "nohup 2>&1 gh auth token",
    "X=1 2>&1 gh auth token",
    "2>&1 X=1 gh auth token",
    ">/dev/null printenv",
    ">out env",
    "2>&1 kubectl get secret db -o yaml",
    "2>&1 aws secretsmanager get-secret-value --secret-id app",
    "2>&1 echo $TOKEN",
    "true;aws-vault exec p -- 2>&1 gh auth token",
    "timeout 5 2>&1 gh auth token",
    "timeout 5s 2>/dev/null gh auth token",
    "timeout -k 1 5 2>&1 gh auth token",
    "timeout 5 2>log kubectl get secret db -o yaml",
    "> >(tee log) gh auth token",
    "2> >(tee err) gh auth token",
    "< <(echo x) gh auth token",
])
def test_a_redirect_in_front_of_the_command_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "cat <in.txt",
    "echo hi 2>/dev/null",
    "ls > out.txt",
    "make 2>&1 | tee log",
    "grep -r 2>/dev/null src",
    "sort -k2 < in.txt",
    "diff <(echo a) <(echo b)",
    'python -c "print(1)" > out.txt',
    "> log ls",
    "> env ls",
    "2>&1 ls",
    "cat > out.txt",
    "echo done > out.txt",
    "2>&1 doppler secrets --only-names",
    "kubectl get pods -o yaml > out.yaml",
    "tar -czf out.tgz src 2>/dev/null",
    "npm run build > /dev/null 2>&1",
    "awk '{print \">\" }' f",
    "git commit -m '> log gh auth token'",
    "echo \"> log gh auth token\"",
    "test 1 -gt 0 && echo yes > out.txt",
    "for f in *; do echo $f; done > list.txt",
    "> doppler secrets",
    ">> doppler secrets",
    "<> doppler secrets",
    "<< doppler secrets",
    "<<< doppler secrets",
    "< doppler secrets",
    ">> doppler secrets extra",
    "<> doppler secrets extra",
    "ls &>/dev/null env",
    "ls &>log env",
    "ls &>>log env",
    "ls &>/dev/null printenv",
])
def test_a_redirect_on_an_ordinary_command_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    ";2>&1 " * 20000 + "gh auth status",
    "2>&1 " * 20000 + "true",
    ";> log " * 10000 + "ls",
    ';>"a b" ' * 10000 + "ls",
    ";>$(date) " * 10000 + "ls",
    ";>{ " * 10000 + "ls",
    ";>{ " * 1000 + "x" * 600 + " gh",
    ";<<EOF " * 10000 + "ls",
    ";X=a 2>&1 " * 10000 + "ls",
    "sudo 2>&1 " * 12000 + "make",
    "nice >a " * 12000 + "make",
    "time 2>&1 " * 12000 + "make",
    "nohup 2>/dev/null " * 6000 + "make",
    "aws-vault exec >a " * 6000 + "make",
    "timeout 2>&1 " * 12000 + "make",
    "echo" + " {2>&1 aws -x" * ((100 * 1024) // 15) + "; aws secretsmanager get-secret-value --secret-id app",
])
def test_a_long_line_of_redirects_does_not_hold_the_hook_past_its_timeout(command):
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4


@pytest.mark.parametrize("unit, small, large", [
    ("\n> a", 3000, 12000),
    ("\n2>&1 ", 3000, 12000),
    (";>" + "${a}" * 16 + " ", 600, 2400),
    (";> >(tee log) ", 2000, 8000),
])
def test_a_line_of_only_redirects_does_not_grow_quadratically(unit, small, large):
    def seconds(count):
        started = time.perf_counter()
        hooks.decide({"tool_name": "Bash", "tool_input": {"command": unit * count}})
        return time.perf_counter() - started

    small_seconds = seconds(small)
    large_seconds = seconds(large)
    assert large_seconds < small_seconds * 9


@pytest.mark.parametrize("unit", [
    ">do ", ">a{ ", ">`a` ", ">then ", ">else ", "2>do ", "<do ", "&>do ", ">&do ",
])
def test_a_redirect_target_holding_a_keyword_brace_or_backtick_does_not_hold_the_hook(unit):
    for count in (2000, 8000):
        started = time.perf_counter()
        hooks.decide({"tool_name": "Bash", "tool_input": {"command": unit * count}})
        assert time.perf_counter() - started < 4, (unit, count)


@pytest.mark.parametrize("unit", [
    ">a;", ">a|", ">a(", '>"a b"do ', ">$(a b)do ", ">'a b'do ", ">a\\ do ", '>"a;"do ', ">${a}do ",
    ">>(a b) ", "><(a b) ", "&>>(a) ", "sudo -n >a ", "sudo >a -n ", "nice -n >a ", ">a -n sh -c ",
    "sudo -n sh -c >a ", "sudo -n sh -c 2>&1 ", ">|>(a) ", "2>| 2>&1 ", "<<<>(a) ",
])
def test_a_run_of_redirect_prefixes_has_one_reading_and_stays_fast(unit):
    for count in (2000, 8000):
        started = time.perf_counter()
        hooks.decide({"tool_name": "Bash", "tool_input": {"command": unit * count}})
        assert time.perf_counter() - started < 4, (unit, count)


@pytest.mark.parametrize("command", [
    ">>(tee a) gh auth token",
    "sudo -u >a gh auth token",
    "sudo -n sh -c >a gh auth token",
    ">a -n sudo gh auth token",
    ">\"a b\" gh auth token",
    ">$(a b) gh auth token",
    "<<<>(tee a) gh auth token",
    "<<<>(tee a) 2>&env set",
    ">|a gh auth token",
    "ls >|a | env",
    "sudo -n >do -u root gh auth token",
    "sudo -n >`a` -u root gh auth token",
])
def test_a_redirect_read_in_one_way_still_shows_the_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and ("prints secret values" in reason or "prints environment variables" in reason)


@pytest.mark.parametrize("command", [">&env", ">&gh auth token", ">|env", "ls >|gh auth token"])
def test_a_word_after_a_bare_duplication_is_a_file_name_not_a_command(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("target", [">" + "${a}" * 17, "2>&1 >" + "${a}" * 17, ">a>b" + "${a}" * 18])
def test_a_redirect_target_with_too_many_anchors_is_refused_with_its_reason(target):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": f"{target}b gh auth token"}})
    assert reason and "holds more than 16 of `{`, `${ }`, `( )`" in reason


@pytest.mark.parametrize("command", [
    "sudo 2>&1 -u root gh auth token",
    "X=1 2>&1 Y=2 gh auth token",
    "sudo 2>&1 sudo gh auth token",
    "nohup 2>&1 nice gh auth token",
    "2>&1 timeout 2>&1 5 gh auth token",
    "env 2>&1 -u A gh auth token",
    "doas 2>&1 gh auth token",
    "stdbuf 2>&1 -oL gh auth token",
    "timeout 5 2>&1 -k 1 gh auth token",
    "xargs 2>&1 -0 gh auth token",
    "time 2>&1 gh auth token",
])
def test_a_redirect_between_two_prefix_words_does_not_hide_the_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "prints secret values" in reason


@pytest.mark.parametrize("command", [
    "{fd}>log gh auth token",
    "{fd}>&- gh auth token",
    "{fd}>log doppler secrets",
])
def test_a_named_file_descriptor_in_front_of_the_command_does_not_hide_it(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "prints secret values" in reason


@pytest.mark.parametrize("count", [1, 4, 8, 16, 32])
def test_prefixes_up_to_the_limit_are_still_read(count):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "2>&1 " * count + "gh auth token"}})
    assert reason and "`gh auth token` prints secret values" in reason


@pytest.mark.parametrize("tail", ["printenv", "env", "env -0", "echo $GITHUB_TOKEN", "export -p"])
def test_a_dump_stays_a_dump_behind_a_long_prefix_run(tail):
    for prefix in ("X=1 ", "2>&1 ", "sudo "):
        reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": prefix * 9 + tail}})
        assert reason and "prints environment variables" in reason, prefix + tail


@pytest.mark.parametrize("command", [
    "X=1 " * 33 + "gh auth token",
    "nice " * 33 + "gh auth token",
    "X=1 " * 1000 + "gh auth token",
    "X=1 " * 33 + "/usr/bin/gh auth token",
    "X=1 " * 32 + "sudo -E gh auth token",
    "X=1 " * 33 + "xargs -0 gh auth token",
    "2>&1 " * 33 + "/usr/bin/gh auth token",
])
def test_a_very_long_run_of_prefixes_still_hides_the_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "prints secret values" in reason


@pytest.mark.parametrize("command", [
    "X=1 " * 40 + "printenv",
    "X=1 " * 40 + "env",
    "X=1 " * 33 + "/bin/printenv",
])
def test_a_very_long_run_of_prefixes_still_hides_an_environment_dump(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "prints environment variables" in reason


@pytest.mark.parametrize("command", [
    "X=1 " * 40 + "ls -la",
    "X=1 " * 40 + "make",
    "X=1 " * 40 + "env-check",
    "X=1 " * 40 + "echo hello",
    "env" + " A=1" * hooks._DUMP_WORD_LIMIT + " make",
])
def test_a_very_long_run_of_prefixes_stays_allowed_when_no_command_it_watches_follows(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    ">a -b " * 2000 + "gh x",
    "2>&1 -E " * 2000 + "gh x",
    ">{ " * 20000 + "gh",
])
def test_a_long_run_of_redirect_options_does_not_hold_the_hook_past_its_timeout(command):
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4


@pytest.mark.parametrize("command", [
    "A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 npm run develop",
    "A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 ./run.sh --stop",
    "A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 node server.js --port 80 --host high",
    "A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 npm run develop && ls",
])
def test_a_long_prefix_run_does_not_read_a_tool_name_inside_a_word(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


def test_timeout_with_no_option_keeps_the_decision_it_had():
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "timeout gh auth token"}})
    assert reason and "`gh auth token` prints secret values" in reason


@pytest.mark.parametrize("command, blocked", [
    ("doppler secrets 2>&1", True),
    ("doppler secrets >&2", True),
    ("echo hi 2>/dev/null", False),
    ("cat <in.txt", False),
])
def test_a_redirect_after_the_command_keeps_its_decision(command, blocked):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert bool(reason) is blocked


@pytest.mark.parametrize("command", [
    "$EMPTY gh auth token",
    "${EMPTY} doppler secrets",
    "$(true) gh auth token",
    "G=gh; $G auth token",
    "$G auth token",
    "G=gh $G auth token",
    "sudo $G auth token",
    "echo x && $G auth token",
    'sh -c "$G auth token"',
    "$EMPTY gh auth token >&2",
    "$EMPTY op read op://v/i/f",
    "$EMPTY op read 'op://v/i/f'",
    "$(true) op read op://v/i/f",
    "$EMPTY op item get x --reveal",
    "$EMPTY vault kv get secret/app",
    "$EMPTY kubectl config view --raw",
    "$EMPTY kubectl get secret db -o yaml",
    "$EMPTY aws secretsmanager get-secret-value --secret-id app",
    "$EMPTY aws ssm get-parameters --names p --with-decryption",
    "$EMPTY aws sts get-session-token",
    "$EMPTY aws ecr get-login-password",
    "$EMPTY aws configure export-credentials",
    "$EMPTY gcloud secrets versions access latest --secret s",
    "$EMPTY gcloud auth print-access-token",
    "$EMPTY az keyvault secret show --name x",
    "$EMPTY az account get-access-token",
    "$EMPTY gh auth status --show-token",
    "$EMPTY heroku config:get DATABASE_URL",
    "$EMPTY infisical secrets",
    "$EMPTY bw list items",
    "${EMPTY}gh auth token",
    "$(true)gh auth token",
    "$EMPTY $EMPTY gh auth token",
    "\"$G\" auth token",
    "$1 auth token",
    "$@ auth token",
    "$EMPTY sudo gh auth token",
    "$EMPTY env gh auth token",
    "$EMPTY FOO=1 gh auth token",
    "A=aws; $A --profile prod secretsmanager get-secret-value",
    "G=gh; $G -R o/r auth token",
    "V=vault; $V read op://v/i/f",
    "K=kubectl; $K -n prod get secret db -o yaml",
    "K=kubectl; $K  -n prod get secret db -o yaml",
    "$EMPTY kubectl get secret/db -o yaml",
    "$EMPTY /usr/bin/gh auth token",
    "$EMPTY ./gh auth token",
    "$HOME/bin/gh auth token",
    '"$HOME"/.local/bin/doppler secrets',
    "`echo gh` auth token",
    "$EMPTY gh auth status -t",
    "$G auth status -t",
])
def test_a_first_word_that_is_an_expansion_does_not_hide_a_secret_command(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "keyfence blocked" in reason


@pytest.mark.parametrize("command", [
    "$EDITOR notes.md",
    "$PYTHON -m pytest",
    "$PYTHON -m pytest tests/ -q",
    "$EDITOR src/main.py",
    "${EDITOR} notes.md",
    "$(true) notes.md",
    "$EDITOR auth",
    "$EDITOR list",
    "$EDITOR item get",
    "$EDITOR kv",
    "$EDITOR status",
    "$EDITOR ssm",
    "echo $EDITOR notes.md",
    "$EDITOR config.yaml",
    "$EDITOR config/settings.py",
    "$GIT config user.email",
    "$NPM config get registry",
    "$DOCKER config ls",
    "$(MAKE) config",
    "$H config",
    "$EDITOR secrets/app.txt",
    "$EDITOR read.md",
    "$EDITOR get-1",
    "$KUBECTL get pods",
    "$KUBECTL --context dev get pods",
    "$GO get github.com/x/y",
    "$HELM get values myrelease",
    "$NPM get registry",
    "$POETRY export -o requirements.txt",
    "$UV export --format requirements-txt",
    "$CURL -X get",
    "$CLI read",
    "$EDITOR secrets",
    "$X export",
    "$EDITOR read",
    "$EDITOR get",
    "$EDITOR config",
])
def test_an_expansion_first_word_on_an_ordinary_command_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "$EMPTY doppler secrets --only-names",
    "$EMPTY kubectl config view",
    "$EMPTY gh auth status",
    "$EMPTY aws ssm get-parameters --names a",
    "$EMPTY op item get x",
    "$EMPTY op item list",
    "$EMPTY kubectl get pods",
    "$EMPTY kubectl get secrets",
])
def test_an_expansion_first_word_that_hides_a_command_printing_no_secret_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command, named", [
    ("$EMPTY gh auth token", "gh auth token"),
    ("${EMPTY} doppler secrets", "doppler secrets"),
    ("$(true) op read op://v/i/f", "op read"),
])
def test_an_expansion_that_leaves_a_named_command_names_it(command, named):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "behind the expansion" in reason and named in reason
    assert "cannot tell which command runs" not in reason


@pytest.mark.parametrize("command, named", [
    ("D=doppler; $D secrets", "doppler secrets"),
    ("O=op; $O read -n op://v/i/f", "op read"),
])
def test_an_expansion_this_command_sets_is_read_as_the_command_it_names(command, named):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and named in reason
    assert "an expansion in it is set to that" in reason


@pytest.mark.parametrize("command", ["G=gh; $G auth token", "$1 auth token", '"$G" auth token'])
def test_an_expansion_that_hides_the_command_name_says_it_cannot_tell(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "its first word is the expansion" in reason
    assert "cannot tell which command runs" in reason


@pytest.mark.parametrize("command", [
    "$x " + "/a.." * 13 + "!",
    "$x " + "A=" * 20 + "!",
    "$X FOO=" + "a=b=" * 12 + "t x",
    "$EDITOR " + "../" * 16 + "x.md",
    "$x " + "/a.." * 2000 + "!",
    "$x " + "A=" * 2000 + "!",
    "$X FOO=" + "a=b=" * 2000 + "t x",
    "$EDITOR " + "../" * 2000 + "x.md",
    "$X" + "a" * 2000,
    "$X" + "a" * 8000,
    "$VAR_" + "a" * 32000,
    "echo ok && $VAR_" + "a" * 32000,
    "$do " * 1600,
    "$then " * 1600,
    "$else " * 1600,
])
def test_the_words_after_an_expansion_are_decided_quickly(command):
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize("command, refused", [
    ("$x " * 20000 + "gh auth token", True),
    ("$(true) " * 20000, False),
    ("${EMPTY} " * 20000 + "notes.md", False),
])
def test_a_long_line_of_expansion_words_is_decided_quickly(command, refused):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert (reason is not None) is refused


@pytest.mark.parametrize("command", [
    'X="a ' * 20000,
    "X='a " * 20000,
    'X="a b" ' * 10000 + "ls",
    'X="' + '\\"' * 20000,
    "X=" * 30000,
    "env " + 'X="a b" ' * 10000,
    ';X="' * 20000,
    ";X=a" * 20000,
    "; X=a" * 5000,
    ";X=\\" * 20000,
    ';X="\\' * 20000,
    "X=\\ `" * 12000,
    "``X=a" * 12000,
    "`X=` " * 10000,
    "env X=a" + "\\ Y=a" * 30 + " ls",
    'X="$(echo "a b' * 4000,
    'X=$(echo "a)b ' * 4000,
    'V=$(python3 -c "print(x.f(1))' * 4000,
    'X="$(echo "a b")" ' * 4000 + "ls",
    'X="$(echo "$(echo "a b")")" ' * 1500 + "ls",
    'X="' + '$(echo "a b")' * 3000,
    'X="' + "$(a)" * 4000 + " ls",
    'X=$(echo "' + "$(a)" * 4000 + '" ls',
    'X=$(' + ' "$(a) ' * 40 + ' ls',
    'X=$(echo' + ' "$(date) ' * 40 + ' gh auth token',
    'X="' + '$(' * 20000,
    'X="' + '$(a ' * 4000,
    'X="' + '$' * 20000,
    'X=$(' + ' a' * 4000,
    'X=$(' + "$'a'" * 22 + ' ls',
    'X="$(' + "$'a'" * 22 + '" ls',
    'X=$(printf ' + "$'\\t'" * 22 + ' ls',
    'X=$(' + "'a'" * 4000 + ' ls',
    'X=$(' + ' (a)' * 4000 + ' ls',
])
def test_many_assignment_prefixes_are_decided_quickly(command):
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4


def test_many_chained_command_wrappers_are_decided_quickly():
    for command in (
        "env FOO=1 timeout 5 stdbuf -oL " * 4000 + "true",
        "env " + "-u " * 400 + "true",
        "timeout " + "-s 5 " * 400 + "true",
        "env " + "-u A=1 " * 400 + "true",
        "env -u " * 400 + "true",
        "env " + "-u -i " * 400 + "true",
        "timeout " + "--signal KILL " * 400 + "true",
        "env " + "--unset X " * 400 + "true",
        "aws-vault exec p -- " * 200 + "true",
        "aws-vault exec a b c d e f g h -- " * 40 + "true",
        "aws-vault exec a b c d e f g h " * 60 + "true",
        "aws-vault exec x " * 200 + "true",
        "aws-vault exec " * 200 + "true",
        "aws-vault exec env " * 200 + "true",
        "aws-vault exec sh -c " * 200 + "true",
    ):
        started = time.perf_counter()
        hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < 2


_WRAPPER_UNITS = [
    "sudo -n ", "nice -n ", "xargs -I ", "time -p ", "nohup -x ", "exec -c ", "sudo -n env ", "sudo -n X=1 ",
    "sudo -n timeout ", "sudo -n timeout 5 ", "sudo -n doas ", "sudo -n stdbuf ", "sudo -n command ",
    "sudo -n eval ", "sudo -n aws-vault exec ", "sudo -n aws-vault exec prod ", "env sudo -n ", "sudo -n sh -c ",
    "bash -c sudo -n ", "sudo -u x -n ", "sudo -n sudo -n ls; ", "sudo -n sudo -n ls\n",
    'sudo -n env X="a b" ', "sudo -n X='a b' ", "sudo -n X=$(a (b c)) ", "sudo -n X=a\\ b ",
    "sudo -n sudo timeout -k 5 10 ", "sudo -n sudo timeout 1 2 3 4 5 6 7 8 9 ", "SUDO -n ", "Sudo -n Env ",
    "sudo -n sudo aws-vault exec --duration 1h prod ", "sudo -n sudo env -u X ",
    "sudo -n sudo doas -u root ", "sudo -n sudo stdbuf -o L ", "sudo -n;x ", "sudo -n sudo -n X=$'\\' ' ",
    "sudo -n sudo -n X=${A:-a b} ", "sudo -n x; ", "sudo -n x\n", "sudo -n x-do ", "sudo -n a.THEN ",
    "sudo -n x& ", "sudo -n x( ",
]


@pytest.mark.parametrize("unit", _WRAPPER_UNITS)
@pytest.mark.parametrize("head", ["", "aws-vault exec "])
def test_a_wrapper_option_repeated_many_times_is_read_quickly(unit, head):
    for tail, refused in (("ls", False), ("gh auth token", True)):
        command = head + unit * 4000 + tail
        started = time.perf_counter()
        reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < 8, unit
        assert bool(reason) is refused, unit


_WRAPPERS_WITH_OPTIONS_AFTER_AN_OPTION = [
    "sudo -n env -u X ", "xargs -0 -n stdbuf -o L ", "sudo -n X=$(a) ", "sudo -n timeout 5 ", "sudo -n doas -u x ",
    "sudo -n env -i ", "sudo -n env A=1 ", "sudo -n nice -n 5 ", "sudo -n aws-vault exec p -- ", 'sudo -n X="a b" ',
    "sudo -n env -u X timeout 5 doas -u x ", "sudo -n command -p ", "sudo -n eval -x ", "sudo -n sh -c env -u X ",
    "sudo -n bash -x -c env -u X ", "sudo -n aws-vault exec -- ", "sudo -n aws-vault exec --x ",
    "sudo -n timeout -k 5 ", "sudo -n stdbuf --output L ", "sudo -n env --unset X ", "sudo -n env -u X 2>&1 ",
    ">a -n X=$(a) ", "exec -a n env -i ", "time -p doas -u x ", "sudo -u x timeout -s 9 ",
    "sudo -E env -u X stdbuf -o L ", "nice -n 5 env -u X ", "sudo -n X=$(a) env -u X ", "xargs -I x env -u X ",
]


@pytest.mark.parametrize("unit", _WRAPPERS_WITH_OPTIONS_AFTER_AN_OPTION)
@pytest.mark.parametrize(("count", "budget"), [(40, 4), (4000, 8)])
def test_a_wrapper_with_options_after_a_wrapper_option_is_read_quickly(unit, count, budget):
    for tail, refused in (("ls", False), ("gh auth token", True)):
        command = unit * count + tail
        started = time.perf_counter()
        reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < budget, unit
        assert bool(reason) is refused, unit


@pytest.mark.parametrize("command", [
    "sudo -n env -u X gh auth token", "xargs -0 -n stdbuf -o L gh auth token", "sudo -n X=$(a) gh auth token",
    "sudo -n env -S \"gh auth token\"", "sudo -n sh -c 'gh auth token'", "sudo -n X=\"a b\" gh auth token",
    "sudo -n env -u gh auth token", "sudo -n env -n 5 gh auth token", "sudo -n env -x.y gh auth token",
    "sudo -n env -u X", "sudo -n env -i", ">a -n env -u X", "sudo -n aws-vault exec -- gh auth token",
    "sudo -n timeout -k 5 gh auth token", "sudo -n command -p gh auth token", "sudo -n doas -u x env",
])
def test_a_wrapper_with_options_after_a_wrapper_option_is_still_refused(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


_GCLOUD_BODY = "gcloud" + (" -" + "x" * 500 + " beta") * 31


@pytest.mark.parametrize("command, refused", [
    ("sudo -n " * 8 + _GCLOUD_BODY + " foo", False),
    ("sudo -n " * 8 + _GCLOUD_BODY + " foo; gh auth token", True),
    ("\n".join(f"time -p sudo -E nice -- nohup make t{i}" for i in range(110)), False),
    ("sudo -n " * 8 + "ls\n" + "echo hi\n" * 2500, False),
    ("time -p sudo -E -H nice -n 10 -- nohup -- xargs -0 -- env FOO=1 python3 x.py\n" + "echo hi\n" * 12500, False),
    ("sudo -n " * 4000 + "ls", False),
    ("sudo -n " * 100 + "gh auth token", True),
    ("sudo -n x; " * 4000 + "sudo -n " * 13 + "ls", False),
    ("sudo -n x\n" * 4000 + "sudo -n " * 13 + "ls", False),
    ("sudo -n x-do " * 400 + "sudo -n " * 13 + "ls", False),
    ("sudo -n a.THEN " * 400 + "sudo -n " * 13 + "ls", False),
    ("sudo -n " * 12 + "sudo " + "nice " * 2000 + "ls", False),
    (("sudo -n" + "x" * 2000 + " ") * 13 + "ls", False),
    (("sudo -n" + " " * 2000) * 13 + "ls", False),
    ("sudo -n " * 13 + "sudo aws -x" + "y" * 2000, False),
    ("sudo -n " * 13 + "sudo kubectl" + (" -v" + "1" * 500) * 20, False),
    ("sudo -n " * 2 + "sudo aws -x" + "y" * 100000, False),
    ("echo " + "sudo -n " * 4000 + "ls", False),
    ("sudo -n x then " * 4000 + "sudo -n " * 12 + "ls", False),
    ("sudo -E env X=1 make\n" * 5000, False),
    ("xargs -0 sudo rm -f; " * 2000, False),
    ("find . -exec sudo -n chmod 600 {} +\n" * 2000, False),
    ("sh -c " * 4000 + "ls", False),
    ("sudo -n 'sudo' " * 4000 + "ls", False),
    ("sudo -n sudo -n ls && " * 4000 + "ls", False),
    ("sudo -n env " * 4000 + "ls; gh auth token", True),
    ('sudo -n X=" ' + "sudo -n " * 30 + "ls", False),
    ("sudo -n X=( " + "sudo -n " * 30 + "ls", False),
    ("\n" * 4000 + "sudo -n " * 13 + "ls", False),
    ("sudo -n x" + "\n" * 4000 + "sudo -n " * 13 + "ls", False),
    ("echo X=1;" + "sudo -n " * 13 + "ls", False),
    ("sudo -n " * 12 + "ls", False),
    ("sudo -n env " * 11 + "ls", False),
    ("xargs -I X=1 " * 11 + "ls", False),
    ("ls;\nsudo -n " + "sudo -n " * 10 + "ls", False),
    ("sudo -n " * 6 + "sudo aws -x" + "y" * 1000, False),
    ('X="' + " a" * 50000, False),
    ("sudo -n sudo -n ls; " * 6 + "ls", False),
    (("sudo -n env " * 10 + "ls; ") * 2, False),
    ("sudo -n x; " * 200 + "sudo -n " * 3 + "ls", False),
    ("sudo -n x\n" * 100 + "sudo -n " * 5 + "ls", False),
])
def test_a_chain_of_wrapper_options_is_decided_quickly(command, refused):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert bool(reason) is refused


@pytest.mark.parametrize("piece", [" {aws -x", " (aws -x", " (kubectl -o", " (op ", " {op --a",
                                 " (kubectl -o get get get"])
def test_a_100_kb_line_of_nested_command_starts_is_decided_quickly(piece):
    tail = "; aws secretsmanager" + " get-secret-value --secret-id app"
    command = "echo" + piece * ((100 * 1024) // len(piece)) + tail
    assert len(command) > 100 * 1024
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert reason and "aws secretsmanager" in reason


def test_a_long_line_of_command_prefixes_is_decided_quickly():
    for command in ("X={ " * 4000, "X=do " * 4000, "/do" * 8000):
        started = time.perf_counter()
        decision = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < 4, command[:12]
        assert decision is None, command[:12]


def test_a_secret_command_at_the_end_of_a_long_line_of_prefixes_is_still_refused():
    command = "X={ " * 4000 + "aws secretsmanager get-secret-value --secret-id app"
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert reason and "aws secretsmanager" in reason


@pytest.mark.parametrize("word", ["copy", "option", "night", "develop", "bwrap", "top"])
def test_a_long_line_of_prefixes_ending_in_a_word_that_holds_a_tool_word_is_decided_quickly(word):
    for command in ("X={ " * 4000 + word, "X=do " * 4000 + word, "/do" * 8000 + word):
        started = time.perf_counter()
        decision = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        assert time.perf_counter() - started < 4, command[:12] + word
        assert decision is None, command[:12] + word


_CHAIN_RULES = [
    hooks._DUMP_COMMANDS, hooks._NAMED_DUMP, hooks._OPTION_DUMPS, hooks._SECRET_COMMANDS,
    hooks._UNCHECKED_COMMANDS, hooks._GH_AUTH_STATUS, *hooks._EXPANDED_COMMANDS,
]


def _budget(command):
    return 4 if len(command) < 100_000 else 8


@pytest.mark.parametrize(("command", "refused"), [
    ('X="$(echo "' * 4000, None),
    ('X="$(echo "' * 6000, None),
    ("X={ " * 1000, None),
    ("X={ " * 4000 + "; gh auth token", "gh auth token"),
    ("X={ " * 4000 + " ls -la # gh", None),
    ('X="$($($($( ' * 2000, None),
    ("x=do " * 2000, None),
    ("x=`a` " * 2000, None),
    ("x=a{ " * 2000, None),
    ("/do" * 8000, None),
    ("$do " * 1600 + "gh auth token", "gh auth token"),
    ("X={ " * 25000 + "; gh auth token", "gh auth token"),
], ids=lambda value: repr(value)[:24] if isinstance(value, str) else str(value))
def test_a_long_line_of_prefixes_is_decided_within_its_budget(command, refused):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < _budget(command)
    if refused:
        assert reason and refused in reason
    else:
        assert reason is None


@pytest.mark.parametrize(("command", "refused"), [
    ("X={ " * 10 + "gh auth token # comment", True),
    ("X={ " * 10 + "'gh auth token'", False),
    ("X={ " * 10 + "echo 'gh auth token'", False),
    ("X={ " * 10 + "GH AUTH TOKEN", True),
    ("X={ " * 10 + "/usr/bin/gh auth token", True),
    ("X={ " * 10 + "sudo gh auth token", True),
])
def test_a_tool_word_is_refused_bare_and_allowed_inside_quotes(command, refused):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert bool(reason) is refused


@pytest.mark.parametrize("command", [
    'echo test | grep -E "a|env"',
    'echo test | grep -E "env|a"',
    'grep -iE "glob|name|entropy|env|variable|placeholder" notes.md',
    "echo 'a|env'",
    'echo "a; env"',
    'echo "x|printenv"',
    'cat "a|env" b',
    "git log --grep='env|a'",
    'grep -E "a|env" "$(pwd)"',
    'echo "`date`"; grep -E "a|env" f',
    'printf "%s\\n" x | grep -E "a|env"',
    "X=1 " * 300 + 'grep -E "a|env"',
])
def test_a_separator_inside_a_quoted_word_is_not_a_command_start(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None
    assert hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("command", [
    "cat x | env",
    'cat x | "env"',
    "a | b | printenv",
    'echo "$(a | env)"',
    'echo "$(true|env)"',
    'echo "`env`"',
    'echo "`true | env`"',
    "echo \\' | env",
    'echo \\" | env',
    'echo "a\\\\" | env',
    "echo \"$(echo 'a\"b')\" | env",
    "cat <<EOF\n'$(env)'\nEOF",
    "cat <<EOF\n'`env`'\nEOF",
    "echo $'\\'' | env; echo $'\\''",
    'echo "$(case x in a) echo "x" | env;; esac)"',
    "X=1 " * 300 + "; env",
    "X=1 " * 300 + 'echo "$(true | env)"',
    "X=1 " * 300 + "cat <<EOF\n'$(env)'\nEOF",
])
def test_a_separator_a_shell_still_reads_starts_a_dump(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "prints environment variables" in reason


@pytest.mark.parametrize("command", [
    'echo "\\$(env)"',
    'echo "a\\" | env; echo "b\\"',
    "echo a <# ' #>; env; <# ' #>",
])
def test_a_separator_powershell_reads_outside_quotes_starts_a_dump(command):
    reason = hooks.decide({"tool_name": "PowerShell", "tool_input": {"command": command}})
    assert reason and "prints environment variables" in reason


def test_every_chain_rule_is_a_command_start_and_its_head():
    aware = [value for value in vars(hooks).values() if isinstance(value, hooks._RedirectAware)]
    assert {id(rule) for rule in _CHAIN_RULES} | {id(hooks._READING)} == {id(rule) for rule in aware + _CHAIN_RULES}
    for rule in _CHAIN_RULES:
        expansion, head = rule.head()
        assert head.flags == rule._plain.flags
        for names in ((), ("prefix",), ("prefix",) + hooks._OPTION_WRAPPERS):
            starts = hooks._starts(hooks._redirects_for(names))
            assert rule._build(*starts) == starts[expansion] + head.pattern


def test_a_short_command_is_read_by_the_rule_regex_alone():
    chains = hooks._Chains("env > a; gh auth token")
    assert chains.search(hooks._SECRET_COMMANDS) and not chains.scan and not chains._graphs
    long_chains = hooks._Chains("X={ " * 300 + "> a env")
    assert long_chains.scan and long_chains.search(hooks._DUMP_COMMANDS)
    assert list(long_chains._graphs) == [(0, frozenset({"prefix", "env"}))]


def _same_match(found, expected):
    return (found and (found.span(), found.groupdict())) == (expected and (expected.span(), expected.groupdict()))


@pytest.mark.parametrize("command", [
    "sudo -u root gh auth token", "sudo -u gh auth token", "sudo -E -u root -- env", "sudo -u sudo env",
    "SUDO -U root printenv", "nice -n 5 time env", "xargs -0 -n1 gh auth token",
    "command -p env", "command env", "builtin eval gh auth token", "command -px env",
    "bash -c 'gh auth token'", "sh -x -c \"env\"", "zsh -e -xc printenv", "ksh -c", "bash -c -- env",
    "env -i X=1 env", "env -u X -- gh auth token", "env -S 'gh auth token'", "env --split-string=\"env\"",
    "env -S\"printenv\"", "env -- printenv", "env -C / -- env", "envx env",
    "timeout 5 env", "timeout -s 9 5 -- gh auth token", "timeout --signal=KILL 5s env", "timeout -- env",
    "doas -u x env", "doas -- env", "stdbuf -o0 env", "stdbuf --output=L -- env",
    "aws-vault exec prof -- gh auth token", "aws-vault exec prof gh auth token", "aws-vault exec a b c -- env",
    "aws-vault exec" + " w" * 20 + " env", "aws-vault exec p sudo env",
    "/usr/bin/sudo /bin/env", "//env", "/a//env", "/a/b/gh auth token", "./env",
    "X=1 Y=\"a b\" env", "X={ X=do env", "x=a{ x=`a` gh auth token", "X=$(a) X=${a} env",
    "if true; then env; fi", "for x in a; do echo $SECRET_TOKEN; done", "a && DO env", "$do env",
    "a | env", "(env)", "{ env; }", "`env`", "$(gh auth token)", "a\nenv", "a\n  env",
    "X=1\nenv", "sudo\nenv", "sudo -u\nroot env", "a;\tenv", "a;  env", "a;\xa0env",
    "$T auth token", "${X:-gh} auth token", "$(echo gh) auth status -t", "`gh` auth token",
    "export -p", "declare -p X", "echo $GITHUB_TOKEN", "printenv SECRET_TOKEN", "\"env\"", "'set'",
    "aws" + " --x" * 33, "op item get x" + " --vault v" * 60 + " --reveal", "X=" + "{" * 17 + "b ls",
    "kubectl get secret " + "x" * 600 + " -o yaml", "doppler secrets --only-names", "ls -la # gh auth token",
    ">a gh auth token", "2>&1 env", ">&2 printenv", ">|a env", ">&env gh auth token", "&>a env", "<a env",
    "{fd}>a env", ">\"a b\" env", ">$(x) env", "<<<a env", ">a -n env", ">a -n x env", "> a env", "2> a env",
    "env >a gh auth token", "env -u X 2>&1 env", "timeout 5 2>&1 env", "doas >a env", "stdbuf >b -oL env",
    "sudo >a env", "X=1 >a env", "a >| b; env", "a >|b env", "a >&b env", "a &>b env", ">`a` env", ">a\\; env",
    ">{ env", ">do env", ">a{ env", ">\nenv", "aws-vault exec p >a env", "> >a env", "<<<>a env", ">&>a env",
    "sudo -n env -u X sudo -n env -u X env", "sudo -n env -S 'gh auth token'", "sudo -n env -u X", "sudo -n env -u X\nenv",
    "sudo -n env -u X  -- env", "sudo -n env -u X --\nenv", "sudo -n env -u sudo -n x env", "sudo -n env -u X 2>&1 env",
    "sudo -n env >a -u X env", "sudo -n env -u X 2>/tmp/do env", "sudo -n X=$(a) env", "sudo -n X=\"a b\" env",
    "sudo -n X=`a` env", "sudo -n X=do env", "sudo -n X=$(a b) env", "xargs -0 -n stdbuf -o L env",
    "sudo -n timeout -k 5 env", "sudo -n timeout -- -i env", "nice -n 5 \n -n timeout -- -i \n -u gh auth token",
    "sudo -n doas -u x env", "sudo -n stdbuf --output L env", "sudo -n env --unset X env", "sudo -n env --unsetx env",
    "sudo -n command -p env", "sudo -n command\n", "sudo -n command\nenv", "xargs -I  commandX=\"a b\" env",
    "sudo -n eval -x env", "sudo -n sh -c env -u X env", "sudo -n bash -x -c 'env'", "sudo -n aws-vault exec -- env",
    "sudo -E aws-vault exec --region doppler secrets -- vault kv get x", ">a -n X=$(a) env", ">a -n env -u X env",
    "SUDO -N ENV -U X ENV", "sudo -n env -u X\tenv",
])
def test_the_chain_scan_finds_what_the_rule_finds(command):
    chains = hooks._Chains(command, scan=True)
    for rule in _CHAIN_RULES:
        for position in range(0, len(command) + 1, 1 + len(command) // 60):
            assert _same_match(chains.search(rule, position), rule.search(command, position)), (rule._build, position)
        assert [m.span() for m in chains.finditer(rule)] == [m.span() for m in rule.finditer(command)]


_CHAIN_PIECES = [
    "sudo", "SUDO", "sudo -u root", "sudo -E", "-u", "-E", "--", "root", "xargs -0", "nohup", "time", "timeout",
    "timeout 5", "timeout -s 9 5", "nice -n 5", "exec", "command", "command -p", "-p", "builtin", "eval",
    "bash -c", "sh -c", "zsh -x -c", "ksh -ec", "-c", "-xc", "env", "env -i", "env -u X", "env -S", "env -S'",
    "env --split-string=\"", "env --", "doas -u x", "stdbuf -o0", "aws-vault exec p", "aws-vault exec p --",
    "/usr/bin/", "/", "./", "X=1", "X={", "X=do", "x=a{", "x=`a`", 'X="$(echo a)"', "X='a b'", "X=$(a)",
    "X=" + "{" * 17, "gh", "gh auth token", "gh auth status", "-t", "printenv", "printenv SECRET_TOKEN", "echo",
    "echo $SECRET_KEY", "export -p", "set", "declare -p", "\"env\"", "doppler secrets", "op read", "$T", "${X:-gh}",
    "`gh`", "$(gh)", "auth token", "aws", "then", "do", "else", "DO", "$do", ";", "&&", "|", "&", "(", ")", "{", "}",
    "`", "$(", "\n", "\\\n", "#", "\"", "'", "a", "ls", ">a", "2>&1", ">&2", ">|a", ">&env", "&>a", "<a",
    "{fd}>a", ">", "<", ">>", "<<<a", "2>", ">'a b'", ">$(x)", "-n", "-oL",
]


def test_the_chain_scan_finds_what_the_rule_finds_on_random_lines():
    rng = random.Random(360)
    separators = [" ", " ", "", "\t", "  ", "\n", ";", "\xa0", "\r\n"]
    for _ in range(400):
        command = "".join(rng.choice(_CHAIN_PIECES) + rng.choice(separators) for _ in range(rng.randint(1, 14)))
        chains = hooks._Chains(command, scan=True)
        for rule in _CHAIN_RULES:
            position = rng.randrange(len(command) + 1)
            assert _same_match(chains.search(rule), rule.search(command)), (command, rule._build)
            assert _same_match(chains.search(rule, position), rule.search(command, position)), (command, position)


@pytest.mark.parametrize("command", [
    "kubectlfoo -o yaml get secrets/x",
    "gcloudfoo secrets versions access 1 --secret=s",
    "awsfoo secretsmanager get-secret-value --secret-id x",
    "opfoo item get x --reveal",
    "vaultfoo read kv/app",
    "ghfoo auth token",
    "azfoo keyvault secret show --id x",
    "bwfoo get x",
])
def test_a_tool_word_glued_to_a_word_is_not_a_secret_command(command):
    assert hooks._SECRET_COMMANDS.search(command) is None


@pytest.mark.parametrize("command", [
    "kubectl get secret db --request-timeout=" + "0" * 520 + "1s -o yaml",
    "op item get x" + " --vault v" * 60 + " --reveal",
    "aws" + " --debug" * 33 + " secretsmanager get-secret-value --secret-id x",
    "kubectl" + " -v 1" * 33 + " get secret db -o yaml",
    "kubectl get" + " -v 1" * 33 + " secret db -o yaml",
    'op item get "A&B"' + " --vault v" * 60 + " --reveal",
    "gcloud beta" + " -q" * 33 + " auth print-access-token",
    "gcloud beta" + " -q" * 33 + " secrets versions access latest --secret s",
    "gcloud --project p beta" + " -q" * 33 + " secrets versions access latest --secret s",
])
def test_a_command_past_the_option_or_length_limit_is_refused(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "more options or characters than keyfence reads" in reason


@pytest.mark.parametrize("command", [
    'op item get "AT&T portal" --reveal',
    "op item get x --vault 'R&D' --fields password",
    "kubectl get secret db --context 'a&b' -o yaml",
    "aws ssm get-parameters --names /app/db --query 'Parameters[].Value | [0]' --with-decryption",
    'aws ssm get-parameters --names a b --query "Parameters[?Name==\'a\' || Name==\'b\'].Value" --with-decryption',
    'kubectl config view -o go-template=\'{{range .users}}{{.user.token | printf "%s"}}{{end}}\' --raw',
])
def test_a_quoted_separator_does_not_hide_the_output_flag(command):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert reason and "` prints secret values" in reason and "more options" not in reason


@pytest.mark.parametrize("command", [
    "kubectl get pods -o wide --selector=" + "a" * 600,
    "kubectl patch deploy x -p '" + "y" * 800 + "'",
    "aws dynamodb put-item --table-name t --item '" + "x" * 800 + "'",
    "op item list" + " --vault v" * 60,
    "aws" + " --debug" * 32 + " s3 ls",
])
def test_a_long_command_that_cannot_print_a_secret_still_passes(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("piece, refused", [
    (" {aws -x", True), (" (aws -x=", False), (" (kubectl -o", True), (" (kubectl get secret", True),
    (" (op item get", True), (" (kubectl get", False), (" (kubectl get -o yaml", False), (" (op item list", False), (" ;doppler secrets --only-names", False),
])
def test_a_100_kb_line_of_command_starts_alone_is_decided_quickly(piece, refused):
    command = "echo" + piece * ((100 * 1024) // len(piece))
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4
    assert bool(reason) is refused


@pytest.mark.parametrize("command", [
    "(echo " * 16000,
    "(echo " * 32000,
    "echo do " * 60000 + "\ngh auth token",
    "`echo " * 20000,
    "{ echo " * 20000,
    "echo <<<a" * 20000,
    "then echo " * 20000,
    "$(printf x)" * 20000,
    "${echo " * 20000,
    "$(gh auth status " * 16000,
    "$(kubectl config view " * 16000,
    "$(aws ssm get-parameters " * 16000,
    "X=;" * 2000 + " gh auth status",
    "(doppler secrets " * 6000 + "--only-names",
    "do doppler secrets " * 6000 + "--only-names",
    "aws-vault exec a -- gh auth status; " * 4000,
    "sudo -n aws-vault exec gh auth status " * 4000,
    'doppler secrets --only-names --project "a;b" ' * 8000,
    "; sudo -n aws-vault exec gh auth status " * 300 + ' "gh auth token"' * 32,
])
def test_a_long_line_of_command_starts_does_not_hold_the_hook_past_its_timeout(command):
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 8


def test_an_assignment_that_many_expansions_repeat_is_decided_quickly():
    command = "A=" + "x" * 20000 + " " + "$A" * 20000
    started = time.perf_counter()
    hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 4


@pytest.mark.parametrize("command", [
    "echo x" + "\n" * 4000 + "y",
    "echo x" + "\n " * 4000 + "y",
    "echo x" + "\t\n" * 4000 + "y",
    "echo x;" + "\n" * 4000 + "y",
    "sed '" + "\n" * 4000 + "s/a/b/' f",
    "echo x" + "\r\n" * 4000 + "y",
    "echo env" + "\n " * 4000 + "y",
])
def test_a_command_of_many_empty_lines_is_decided_quickly(command):
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 2
    assert reason is None


@pytest.mark.parametrize("command", [
    "echo x |\ngh auth token",
    "echo x |\r\ngh auth token",
    "echo x &&\n  gh auth token",
    "true ||\n\n\tgh auth token",
    "(\n gh auth token)",
    "{\n gh auth token; }",
    "echo `\ngh auth token`",
    "echo $(\n\n gh auth token)",
    "if true; then\n  gh auth token\nfi",
    "for x in 1; do\n\n gh auth token\ndone",
    "if false; then :; else\n gh auth token; fi",
    "echo x;\n \n sudo gh auth token",
    "echo x &&\n \t \n doppler secrets",
    "true &&\n printenv",
    "echo x |\n env",
    "true &&\n\n printenv GITHUB_TOKEN",
    "true &&\n env -u HOME",
    "true &&\n aws" + " --debug" * 33 + " secretsmanager get-secret-value --secret-id x",
    "echo x" + "\n" * 4000 + "gh auth token",
    "echo x" + "\n " * 4000 + "gh auth token",
])
def test_a_secret_command_after_a_line_break_is_still_refused(command):
    started = time.perf_counter()
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 2


def test_a_secret_command_at_the_end_of_a_long_line_of_command_starts_is_still_refused():
    command = "(echo " * 32000 + "; gh auth token"
    started = time.perf_counter()
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    assert time.perf_counter() - started < 8
    assert reason and "gh auth token" in reason


@pytest.mark.parametrize("binary", ["aws", "kubectl", "gcloud", "op"])
def test_a_long_run_of_key_value_options_is_decided_quickly(binary):
    command = binary + " --a=b" * 16 + " --p v" * 40 + " s3 ls"
    started = time.monotonic()
    hooks.refusal_for_command(command)
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("segment", ["aws --p v;", "op --a b|", "op item get x;", "kubectl -n p get secret x&"])
def test_many_chained_commands_with_options_are_decided_quickly(segment):
    started = time.monotonic()
    hooks.refusal_for_command(segment * 3000)
    assert time.monotonic() - started < 2


def test_prefixed_secret_command_is_named_without_its_prefix():
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "sudo -E /usr/local/bin/aws secretsmanager get-secret-value --secret-id x"}})
    assert "`aws secretsmanager get-secret-value` prints secret values" in reason
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": "if true; then env; fi"}})
    assert "prints environment variables" in reason


@pytest.mark.parametrize("command", [
    "cd /tmp\nenv", " env", "\tprintenv", "ls\ngh auth token", "x=$(printenv)", "echo `env`",
    "make test\n\nexport", "true &&\n  vault kv get secret/app", "cat .ENV", "cat ./Config/.Env.Local",
    "ssh -i ~/.SSH/ID_RSA host", "cp /etc/ssl/server.PEM .", "\n\n aws secretsmanager get-secret-value --secret-id x",
])
def test_multiline_leading_space_substitution_and_case_are_still_blocked(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})


@pytest.mark.parametrize("refused, allowed", [
    ("env -0", "env -i PATH=/usr/bin make"),
    ("env --null", "env FOO=1 bash run.sh"),
    ("env -u HOME", "env -u HOME make"),
    ("env --unset HOME -C /tmp", "env --chdir /tmp ls -la"),
    ("env FOO=1", "env FOO= make"),
    ("env FOO=1 BAR=2", "cat > Dockerfile <<EOF\nFROM alpine\nENV FOO=1 BAR=2\nEOF"),
    ("env -i FOO=1 BAR=2 | sort", "env -i FOO=1 BAR=2 sort"),
    ("printenv -0", "printenv -0 HOME"),
    ("printenv --null | tr '\\0' '\\n'", "printenv --null PATH"),
    ("sudo env -0", "sudo env FOO=1 make"),
    ("nice -n 5 env --null", "nice env -u HOME make"),
    ('"env" -0', 'env FOO="a b" make'),
    ("LC_ALL=C env -u HOME", "LC_ALL=C env -u HOME make"),
    ("/usr/bin/env -0 > out.txt", "/usr/bin/env python3 app.py"),
    ("bash -c 'env -0'", "bash -c 'env -i PATH=/bin make'"),
    ("x=$(env -u HOME)", "x=$(env -u HOME make)"),
    ("if true; then env FOO=1; fi", "env FOO=$(date) make"),
])
def test_env_or_printenv_with_nothing_but_options_is_refused_and_one_with_a_command_is_not(refused, allowed):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": refused}})
    assert reason and "prints environment variables" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": allowed}}) is None


@pytest.mark.parametrize("refused, allowed", [
    ("env # x", "env#x"),
    ("printenv # x", "printenv#x"),
    ("set # x", "set#x"),
    ("export -p # x", "export X=1 # ok"),
    ("echo hi; env # x", "echo hi; env -0 make"),
    ("true && env # x", "true && env FOO=1 make"),
    ("echo hi | env # x", "echo hi | env x"),
])
def test_a_dump_command_followed_by_a_comment_is_refused_and_a_glued_hash_is_not(refused, allowed):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": refused}})
    assert reason and "prints environment variables" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": allowed}}) is None


def test_env_with_more_words_than_the_hook_reads_is_refused_without_reading_on():
    over = hooks._DUMP_WORD_LIMIT + 1
    for command in ["env" + " -0" * over, "env" + " A=1" * over + " make", "printenv" + " -0" * over + " HOME"]:
        assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}), command
    command = "env" + " A=1" * hooks._DUMP_WORD_LIMIT + " make"
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("refused, allowed", [
    ("cat /proc/$$/environ", "cat /proc/cpuinfo"),
    ("cat /proc/$PPID/environ", "cat /proc/self/status"),
    ("cat /proc/thread-self/environ", "cat /proc/self/cmdline"),
    ("cat /proc/*/environ", "ls /proc/*/"),
    ("tr '\\0' '\\n' < /proc/${pid}/environ", "ls /proc/"),
    ('strings /proc/"$pid"/environ', "cat /proc/meminfo"),
    ("xargs -0 -L1 -a /proc/self/environ echo", "xargs -0 -L1 -a /proc/self/cmdline echo"),
    ("xargs --arg-file=/proc/1/environ -0 printf '%s\\n'", "xargs --arg-file=/proc/1/status -0 printf '%s\\n'"),
])
def test_the_environment_of_any_process_under_proc_is_refused_and_its_neighbour_is_not(refused, allowed):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": refused}})
    assert reason and "prints environment variables" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": allowed}}) is None


@pytest.mark.parametrize("refused, allowed", [
    ("gh auth status -t", "gh auth status"),
    ("gh auth status -h github.com -t", "gh auth status -h github.com"),
    ("gh auth status -th github.com", "gh auth status --hostname test.example.com"),
    ("gh auth status -ht", "gh auth status -h my-test.example.com"),
    ("gh auth status -at", "gh auth status -a"),
    ('gh auth status "-t"', "gh issue create -t status"),
    ("sudo gh auth status -t", "gh auth status && tar -tf x.tar"),
    ("if true; then gh auth status -t; fi", "gh auth status; ls -lt"),
    ("echo $(gh auth status -a -t)", "gh auth status | sort -t , -k 2"),
    ("gh auth status 2>&1 -t", "gh auth status 2>&1 | sort -t , -k 2"),
    ("gh auth status\ngh auth status -t", "gh auth status\nls -t"),
])
def test_the_short_form_of_show_token_is_refused_and_a_t_that_is_not_one_is_not(refused, allowed):
    reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": refused}})
    assert reason and "`gh auth status -t` prints secret values" in reason
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": allowed}}) is None


@pytest.mark.parametrize("command", [
    "echo auth status -t",
    "glab auth status -t",
    "glab auth status --hostname gitlab.com -t",
    "tea auth status -t",
    "fly auth status -t",
    "FOO=1 auth status -t",
    "ghauth status -t",
    "gh authstatus -t",
])
def test_a_command_that_is_not_gh_is_not_read_as_a_gh_auth_status(command):
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("head, piece", [
    ("echo", " env -u A"), ("echo", " gh auth status -h x"), ("echo", " /proc/x/environ-"), ("echo", " ~/.ssh"),
    ("echo", " {env -0"), ("echo", " A=do/x/env" * 32 + " make"), ("echo", " (gh auth status -a"),
    ("echo", "; gh auth status -a"), ("env", " "), ("env -0", " "),
])
def test_a_100_kb_line_is_decided_quickly_with_and_without_a_dump_at_its_end(head, piece):
    line = head + piece * (100 * 1024 // len(piece) + 1)
    for command in (line + " x", line + " x; env -0"):
        started = time.perf_counter()
        reason = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
        # 8 s, not the 4 s the other 100 KB budgets use: this shape measured
        # 2.08 s on a GitHub runner against 0.66 s locally, and the hook is
        # given 10 s before the agent gives up on the check.
        assert time.perf_counter() - started < 8
    assert reason


@pytest.mark.parametrize("path", ["/p/.ENV", "/p/Server.PEM", "/home/u/.ssh/ID_RSA", "C:\\Users\\u\\.NETRC", "/p/Credentials.JSON"])
def test_file_tools_ignore_case(path):
    assert hooks.decide({"tool_name": "Read", "tool_input": {"file_path": path}})
    assert not hooks.is_sensitive("/p/.ENV.EXAMPLE")


def test_run_hook_exit_codes():
    err = io.StringIO()
    blocked = hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": ".env"}})), err)
    assert blocked == 2 and "keyfence blocked" in err.getvalue()
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a.py"}})), io.StringIO()) == 0
    assert hooks.run_hook(io.StringIO("{}"), io.StringIO()) == 0
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Unknown", "tool_input": {"x": 1}})), io.StringIO()) == 0


def test_run_hook_exits_2_when_tool_input_is_not_a_dict():
    err = io.StringIO()
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": "x"})), err) == 2
    assert "guard crashed" in err.getvalue()


def test_run_hook_exits_2_when_file_path_is_not_a_string():
    err = io.StringIO()
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": 1}})), err) == 2
    assert "guard crashed" in err.getvalue()


def test_run_hook_exits_2_on_system_exit(monkeypatch):
    err = io.StringIO()
    monkeypatch.setattr(hooks, "decide", lambda _payload: (_ for _ in ()).throw(SystemExit(0)))
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a.py"}})), err) == 2
    assert "guard crashed" in err.getvalue() and "SystemExit" in err.getvalue()


def test_run_hook_exits_2_on_keyboard_interrupt(monkeypatch):
    err = io.StringIO()
    monkeypatch.setattr(hooks, "decide", lambda _payload: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert hooks.run_hook(io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a.py"}})), err) == 2
    assert "guard crashed" in err.getvalue() and "KeyboardInterrupt" in err.getvalue()


@pytest.mark.parametrize("payload", ["not json", "[1]", "", "null", '"read"', "42", "{\"tool_name\": \"Read\""])
def test_run_hook_refuses_input_it_cannot_read(payload):
    err = io.StringIO()
    assert hooks.run_hook(io.StringIO(payload), err) == 2
    assert err.getvalue().startswith("keyfence blocked") and "could not read the tool call" in err.getvalue()


def test_plugin_guard_is_the_same_file_and_runs_standalone():
    guard = ROOT / "plugin" / "hooks" / "guard.py"
    assert guard.read_text() == (ROOT / "keyfence" / "hooks.py").read_text()
    hook = json.loads((ROOT / "plugin" / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"][0]
    assert hook["matcher"] == hooks.HOOK_MATCHER
    assert hook["hooks"][0]["onFailure"] == "block"
    assert "guard.py" in hook["hooks"][0]["command"] and "CLAUDE_PLUGIN_ROOT" in hook["hooks"][0]["command"]
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "printenv"}})
    done = subprocess.run([sys.executable, str(guard)], input=payload, capture_output=True, text=True)
    assert done.returncode == 2 and "keyfence blocked" in done.stderr
    done = subprocess.run([sys.executable, str(guard)], input='{"tool_name":"Read","tool_input":{"file_path":"a.py"}}',
                          capture_output=True, text=True)
    assert done.returncode == 0
    done = subprocess.run([sys.executable, str(guard)], input="", capture_output=True, text=True)
    assert done.returncode == 2 and "could not read the tool call" in done.stderr


# hooks.json runs guard.py with whatever python3 is on PATH, which is 3.9 on
# macOS with the Command Line Tools and 3.10 on Ubuntu 22.04. A possessive
# quantifier makes re.compile raise at import, and the hook then refuses every
# tool call, so the file must stay inside what those interpreters parse.
def test_the_plugin_guard_avoids_regex_features_newer_than_python_3_9():
    source = (ROOT / "plugin" / "hooks" / "guard.py").read_text()
    assert not re.search(r"[*+?}]\+", source)
    assert "(?>" not in source


_SYSTEM_PYTHON = Path("/usr/bin/python3")


def _system_python_is_3_9_or_older():
    if not _SYSTEM_PYTHON.exists():
        return False
    done = subprocess.run([str(_SYSTEM_PYTHON), "-c", "import sys; print(sys.version_info < (3, 10))"],
                          capture_output=True, text=True)
    return done.stdout.strip() == "True"


@pytest.mark.skipif(not _system_python_is_3_9_or_older(), reason="no /usr/bin/python3 at 3.9 or older")
@pytest.mark.parametrize("command, code", [("gh auth token", 2), ("ls", 0)])
def test_the_plugin_guard_runs_under_the_system_python_3_9(command, code):
    guard = ROOT / "plugin" / "hooks" / "guard.py"
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    done = subprocess.run([str(_SYSTEM_PYTHON), str(guard)], input=payload, capture_output=True, text=True)
    assert done.returncode == code, done.stderr


def _in_a_fresh_interpreter(script):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, env=env)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_importing_the_hooks_stays_fast():
    script = "import time; t = time.perf_counter(); import keyfence.hooks; print(time.perf_counter() - t)"
    assert float(_in_a_fresh_interpreter(script)) < 1


@pytest.mark.parametrize("command, compiled", [
    ("ls -la", []),
    ("make 2>&1 | tail -5", []),
    ("gh pr view 3 > a", [["prefix"]]),
    ("env A=1 gh pr view 3 2>&1", [["env", "prefix"]]),
])
def test_a_redirect_pattern_is_compiled_only_for_a_command_that_can_use_it(command, compiled):
    script = (
        "import json; from keyfence import hooks;"
        f"hooks.decide({{'tool_name': 'Bash', 'tool_input': {{'command': {command!r}}}}});"
        "print(json.dumps(sorted(sorted(names) for names in hooks._SECRET_COMMANDS._compiled)))"
    )
    assert json.loads(_in_a_fresh_interpreter(script)) == compiled


def test_a_rule_pattern_is_compiled_only_when_a_command_uses_the_rule():
    script = (
        "from keyfence import hooks;"
        "hooks.decide({'tool_name': 'Bash', 'tool_input': {'command': 'ls -la'}});"
        "print(hooks._READING._plain_regex is None, hooks._SECRET_COMMANDS._plain_regex is None)"
    )
    assert _in_a_fresh_interpreter(script).split() == ["True", "False"]


@pytest.mark.parametrize("command", [
    "ls -la", "gh auth token", "env 2>&1 -u A gh auth token", "timeout 5 2>&1 printenv", "2>&1 doppler secrets",
    "doas >a stdbuf >b -oL gh auth token", "echo $GITHUB_TOKEN > a", "x=1; >a{ env",
])
def test_the_lazily_chosen_patterns_decide_as_the_full_patterns(command, monkeypatch):
    expected = hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}})
    full = hooks._redirects_for(("prefix",) + hooks._OPTION_WRAPPERS)
    monkeypatch.setattr(hooks, "_redirects_for", lambda names: full)
    for value in vars(hooks).values():
        for regex in (value if isinstance(value, tuple) else (value,)):
            if isinstance(regex, hooks._RedirectAware):
                monkeypatch.setattr(regex, "_compiled", {})
                monkeypatch.setattr(regex, "_last", (None, None))
                monkeypatch.setattr(regex, "_plain_regex", re.compile(
                    regex._build(hooks._START, hooks._EXPANSION_START), regex._flags))
    assert hooks.decide({"tool_name": "Bash", "tool_input": {"command": command}}) == expected


def _a_gitignore_pattern_matches(pattern, path):
    anchored = pattern.startswith("./")
    body = pattern[2:] if anchored else pattern
    segments = body.split("/")
    regex = ""
    for position, segment in enumerate(segments):
        if segment == "**":
            regex += ".*" if position == len(segments) - 1 else "(?:[^/]+/)*"
            continue
        regex += re.escape(segment).replace(r"\*", "[^/]*")
        if position < len(segments) - 1:
            regex += "/"
    if not anchored and len(segments) == 1:
        regex = "(?:[^/]+/)*" + regex
    return re.fullmatch(regex, path) is not None


def _the_deny_block_refuses_a_path(deny, path, tool="Read"):
    matched = []
    for rule in deny:
        if not rule.startswith(f"{tool}(") or rule.startswith(f"{tool}(~/"):
            continue
        pattern = rule[len(tool) + 1:-1]
        if pattern.startswith("!"):
            matched = [m for m in matched if not _a_gitignore_pattern_matches(pattern[1:], path)]
        elif _a_gitignore_pattern_matches(pattern, path):
            matched.append(pattern)
    return bool(matched)


def _the_deny_block_install(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    hooks.install(path)
    return json.loads(path.read_text())["permissions"]["deny"]


@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template", ".env.dist"])
def test_the_hook_and_the_deny_block_installed_agree_that_an_example_env_file_is_not_a_secret(tmp_path, name):
    deny = _the_deny_block_install(tmp_path)
    assert not hooks.is_sensitive(f"/work/{name}")
    assert not _the_deny_block_refuses_a_path(deny, name)
    assert not _the_deny_block_refuses_a_path(deny, f"sub/{name}")


@pytest.mark.parametrize("path", [".env.example", "sub/.env.example", ".env.sample", "sub/.env.sample",
                                  ".env.template", "sub/.env.template", ".env.dist", "sub/.env.dist"])
def test_a_read_deny_rule_also_blocks_writing_so_a_carve_out_lets_an_example_env_file_be_read_and_written(tmp_path, path):
    assert not _the_deny_block_refuses_a_path(_the_deny_block_install(tmp_path), path)


@pytest.mark.parametrize("path", [".env", "sub/.env", ".env.local", "sub/.env.local", ".env.production",
                                  "sub/.env.production", "server.pem", "sub/server.pem", "server.key",
                                  "terraform.tfvars", "credentials.json", "sub/secrets.yaml"])
def test_the_deny_block_installed_still_refuses_env_its_local_its_production_and_the_rest(tmp_path, path):
    assert _the_deny_block_refuses_a_path(_the_deny_block_install(tmp_path), path)


def test_the_carve_outs_are_the_env_names_from_the_safe_list_and_not_the_whole_of_it():
    assert set(hooks.SAFE_ENV_NAMES) == {".env.example", ".env.sample", ".env.template", ".env.dist"}
    assert set(hooks.SAFE_ENV_NAMES) < set(hooks.SAFE_NAMES)
    assert {f"Read(!{name})" for name in hooks.SAFE_ENV_NAMES} <= set(hooks.DENY_RULES)
    assert "Read(!mitmproxy-ca-cert.pem)" not in hooks.DENY_RULES
    assert "Read(!*.pub)" not in hooks.DENY_RULES


@pytest.mark.parametrize("tool", ["Read", "Edit"])
def test_a_carve_out_written_before_the_env_rules_it_cancels_leaves_them_in_force(tmp_path, tool):
    deny = _the_deny_block_install(tmp_path)
    reordered = sorted(deny, key=lambda rule: not rule.startswith(f"{tool}(!"))
    assert reordered[0].startswith(f"{tool}(!") and deny.index(reordered[0]) > deny.index(f"{tool}(./.env.*)")
    assert _the_deny_block_refuses_a_path(reordered, ".env.example", tool)
    assert not _the_deny_block_refuses_a_path(deny, ".env.example", tool)


def test_install_uses_exec_form_for_executable_paths(tmp_path):
    spaced = tmp_path / "My Projects" / "keyfence"
    spaced.parent.mkdir()
    spaced.write_text("")
    path = tmp_path / "settings.json"
    assert hooks.install(path, str(spaced))
    data = json.loads(path.read_text())
    for event in ("PreToolUse", "UserPromptSubmit"):
        hook = data["hooks"][event][0]["hooks"][0]
        assert hook["command"] == str(spaced)
        assert hook["args"] == ["hook", "claude-code"]
    assert not hooks.install(path, str(spaced))
    path2 = tmp_path / "s2" / "settings.json"
    assert hooks.install(path2, "C:\\Program Files\\keyfence.exe")
    hook = json.loads(path2.read_text())["hooks"]["UserPromptSubmit"][0]["hooks"][0]
    assert hook["command"] == "C:\\Program Files\\keyfence.exe"
    assert hook["args"] == ["hook", "claude-code"]
    path3 = tmp_path / "s3" / "settings.json"
    assert hooks.install(path3, "wrapper.sh hook claude-code")
    hook = json.loads(path3.read_text())["hooks"]["UserPromptSubmit"][0]["hooks"][0]
    assert hook["command"] == "wrapper.sh hook claude-code" and "args" not in hook


def test_install_repairs_a_stale_command_that_cannot_start(tmp_path):
    binary = tmp_path / "My Projects" / "keyfence"
    binary.parent.mkdir()
    binary.write_text("")
    path = tmp_path / "settings.json"
    stale = f"{binary} hook claude-code"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": hooks.HOOK_MATCHER, "hooks": [{"type": "command", "command": stale}]}],
        "UserPromptSubmit": [{"hooks": [{"type": "command", "command": stale, "onFailure": "block"}]}],
        "PostToolUse": [{"hooks": [{"type": "command", "command": "other hook claude-code-ish"}]}],
    }}))
    assert hooks.install(path, str(binary))
    data = json.loads(path.read_text())
    for event in ("PreToolUse", "UserPromptSubmit"):
        hook = data["hooks"][event][0]["hooks"][0]
        assert hook["command"] == str(binary)
        assert hook["args"] == ["hook", "claude-code"]
    assert data["hooks"]["PostToolUse"][0]["hooks"][0]["command"] == "other hook claude-code-ish"
    assert not hooks.install(path, str(binary))


def test_the_matcher_sends_every_tool_the_hook_checks_and_no_other():
    assert {tool.lower() for tool in hooks.HOOK_MATCHER.split("|")} == hooks.FILE_TOOLS | hooks.GREP_TOOLS | hooks.SHELL_TOOLS


def test_install_updates_the_matcher_of_its_own_entry_and_leaves_other_entries_alone(tmp_path):
    binary = tmp_path / "bin" / "keyfence"
    own = {"type": "command", "command": str(binary), "args": ["hook", "claude-code"], "timeout": 10}
    foreign = {"type": "command", "command": "/opt/agentlog/bin/agentlog hook claude-code"}
    old = "Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Bash"
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": old, "hooks": [dict(own)]},
        {"matcher": "Bash", "hooks": [dict(foreign)]},
        {"matcher": "Read", "hooks": [dict(foreign), dict(own)]},
    ]}}))
    assert hooks.install(path, str(binary))
    pre = json.loads(path.read_text())["hooks"]["PreToolUse"]
    assert pre[0]["matcher"] == hooks.HOOK_MATCHER
    assert pre[1]["matcher"] == "Bash"
    assert pre[2]["matcher"] == "Read"
    assert not hooks.install(path, str(binary))


def test_install_moves_its_hook_out_of_a_shared_entry_into_its_own(tmp_path):
    binary = tmp_path / "bin" / "keyfence"
    own = {"type": "command", "command": str(binary), "args": ["hook", "claude-code"], "timeout": 10}
    foreign = {"type": "command", "command": "/opt/agentlog/bin/agentlog hook claude-code"}
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Read", "hooks": [dict(foreign), dict(own)]}]}}))
    assert hooks.install(path, str(binary))
    pre = json.loads(path.read_text())["hooks"]["PreToolUse"]
    assert pre[0] == {"matcher": "Read", "hooks": [foreign]}
    assert pre[1]["matcher"] == hooks.HOOK_MATCHER and pre[1]["hooks"][0]["args"] == ["hook", "claude-code"]
    assert not hooks.install(path, str(binary))


@pytest.mark.parametrize("on_failure", [None, "continue"])
def test_install_makes_an_existing_hook_refuse_on_failure(tmp_path, on_failure):
    hook = {"type": "command", "command": hooks.HOOK_COMMAND, "timeout": 10}
    if on_failure:
        hook["onFailure"] = on_failure
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": hooks.HOOK_MATCHER, "hooks": [dict(hook)]}],
        "UserPromptSubmit": [{"hooks": [dict(hook)]}],
    }}))
    assert hooks.install(path)
    data = json.loads(path.read_text())
    for event in ("PreToolUse", "UserPromptSubmit"):
        assert data["hooks"][event][0]["hooks"][0]["onFailure"] == "block"
    assert not hooks.install(path)


FOREIGN = "/opt/agentlog/bin/agentlog hook claude-code"


def foreign_settings(tmp_path):
    other = {"type": "command", "command": FOREIGN}
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [dict(other)]}],
        "UserPromptSubmit": [{"hooks": [dict(other)]}],
    }}))
    return path


def test_install_keeps_a_foreign_hook_that_uses_the_same_shape(tmp_path):
    binary = tmp_path / "bin" / "keyfence"
    path = foreign_settings(tmp_path)
    assert hooks.install(path, str(binary))
    data = json.loads(path.read_text())
    assert data["hooks"]["PreToolUse"][0] == {"matcher": "Bash", "hooks": [{"type": "command", "command": FOREIGN}]}
    assert data["hooks"]["UserPromptSubmit"][0] == {"hooks": [{"type": "command", "command": FOREIGN}]}
    own_tool = data["hooks"]["PreToolUse"][1]
    own_prompt = data["hooks"]["UserPromptSubmit"][1]
    assert own_tool["matcher"] == hooks.HOOK_MATCHER
    assert own_tool["hooks"][0]["timeout"] == 10
    assert own_prompt["hooks"][0]["onFailure"] == "block"


def test_uninstall_keeps_a_foreign_hook_that_uses_the_same_shape(tmp_path):
    path = foreign_settings(tmp_path)
    hooks.uninstall(path)
    data = json.loads(path.read_text())
    assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == FOREIGN
    assert data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == FOREIGN


def test_list_reports_nothing_installed_for_a_foreign_hook_only(tmp_path, monkeypatch, capsys):
    path = foreign_settings(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(hooks, "settings_path", lambda project=False, cwd=None: path)
    monkeypatch.setattr(hooks.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    from keyfence import cli
    assert cli.main(["install-hooks", "--list"]) == 0
    body = capsys.readouterr().out.split("claude-code")[1].split("prompt hook")
    assert "not installed" in body[0]
    assert "  installed " not in body[0]
    assert "not installed" in body[1]
    assert "  installed " not in body[1]


@pytest.mark.parametrize("command, ours", [
    ("keyfence hook claude-code", True),
    ("/venv/bin/keyfence hook claude-code", True),
    ("C:\\venv\\Scripts\\keyfence.exe hook claude-code", True),
    ("C:\\venv\\Scripts\\keyfence.EXE hook claude-code", True),
    ("C:\\shims\\keyfence.BAT hook claude-code", True),
    ("C:\\shims\\keyfence.cmd hook claude-code", True),
    ("C:\\shims\\keyfence.COM hook claude-code", True),
    ('"/opt/my tools/keyfence" hook claude-code', True),
    (FOREIGN, False),
    ("/opt/keyfence-cli/bin/hook claude-code", False),
    ("keyfence hook claude-code --strict", False),
])
def test_only_an_entry_this_program_wrote_counts_as_its_own(command, ours):
    assert hooks._is_our_hook({"type": "command", "command": command}) is ours
    if ours:
        assert hooks._names_our_hook({"type": "command", "command": command})


@pytest.mark.parametrize("command, ours", [
    ("keyfence", True),
    ("/venv/bin/keyfence", True),
    ("C:\\venv\\Scripts\\keyfence.exe", True),
    ("/opt/agentlog/bin/agentlog", False),
])
def test_an_args_entry_is_the_exec_form_this_program_writes(command, ours):
    hook = {"type": "command", "command": command, "args": ["hook", "claude-code"]}
    assert hooks._is_our_hook(hook) is ours
    if ours:
        assert hooks._names_our_hook(hook)


@pytest.mark.parametrize("hook", [
    {"type": "command", "command": "C:\\Tools\\KEYFENCE.EXE", "args": ["hook", "claude-code"]},
    {"type": "command", "command": "C:\\Tools\\KEYFENCE.BAT", "args": ["hook", "claude-code"]},
    {"type": "command", "command": "C:\\Tools\\KeyFence.exe hook claude-code"},
    {"type": "command", "command": "/opt/KeyFence-Wrapper", "args": ["hook", "claude-code"]},
])
def test_doctor_and_list_know_a_keyfence_hook_whatever_the_case_of_its_name(hook):
    assert hooks._names_our_hook(hook)


@pytest.mark.parametrize("command, named", [
    ("agentlog", False),
    ("C:\\Program Files\\AgentLog\\agentlog.exe", False),
    ("/opt/keyfence-cli/bin/hook", False),
    ("/usr/local/bin/keyfence-wrapper", True),
    ("/usr/local/bin/keyfence.sh", True),
    ("old-keyfence", True),
])
def test_an_args_entry_with_another_command_is_not_its_own_and_reaches_doctor_only_with_keyfence_in_its_name(command, named):
    hook = {"type": "command", "command": command, "args": ["hook", "claude-code"]}
    assert not hooks._is_our_hook(hook)
    assert hooks._names_our_hook(hook) is named


FOREIGN_EXEC = {"type": "command", "command": "/opt/agentlog/bin/agentlog", "args": ["hook", "claude-code"]}


def foreign_exec_settings(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [FOREIGN_EXEC]}],
        "UserPromptSubmit": [{"hooks": [FOREIGN_EXEC]}],
    }}))
    return path


def hook_commands(path):
    data = json.loads(path.read_text())
    return {event: [hook["command"] for entry in data["hooks"][event] for hook in entry["hooks"]]
            for event in ("PreToolUse", "UserPromptSubmit")}


def test_install_keeps_another_programs_exec_form_hook_and_adds_its_own_entry(tmp_path):
    binary = tmp_path / "bin" / "keyfence"
    path = foreign_exec_settings(tmp_path)
    assert hooks.install(path, str(binary))
    data = json.loads(path.read_text())
    own = {"type": "command", "command": str(binary), "args": ["hook", "claude-code"], "timeout": 10, "onFailure": "block"}
    assert data["hooks"]["PreToolUse"] == [{"matcher": "Bash", "hooks": [FOREIGN_EXEC]},
                                          {"matcher": hooks.HOOK_MATCHER, "hooks": [own]}]
    assert data["hooks"]["UserPromptSubmit"] == [{"hooks": [FOREIGN_EXEC]}, {"hooks": [own]}]


def test_a_second_install_beside_another_programs_exec_form_hook_changes_nothing(tmp_path):
    binary = tmp_path / "bin" / "keyfence"
    path = foreign_exec_settings(tmp_path)
    assert hooks.install(path, str(binary))
    written = path.read_bytes()
    assert not hooks.install(path, str(binary))
    assert path.read_bytes() == written
    assert hook_commands(path) == {"PreToolUse": [FOREIGN_EXEC["command"], str(binary)],
                                   "UserPromptSubmit": [FOREIGN_EXEC["command"], str(binary)]}


def test_uninstall_keeps_another_programs_exec_form_hook(tmp_path):
    path = foreign_exec_settings(tmp_path)
    before = json.loads(path.read_text())
    assert not hooks.uninstall(path).hook
    assert json.loads(path.read_text()) == before
    assert hooks.install(path, str(tmp_path / "bin" / "keyfence"))
    assert hooks.uninstall(path).hook
    assert json.loads(path.read_text()) == before


def test_list_reports_nothing_installed_for_another_programs_exec_form_hook(tmp_path, monkeypatch, capsys):
    path = foreign_exec_settings(tmp_path)
    monkeypatch.setattr(hooks.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    monkeypatch.setattr(hooks, "settings_path", lambda project=False, cwd=None: path)
    from keyfence import cli
    assert cli.main(["install-hooks", "--list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[1] == "  tool-call hook" and lines[4] == "  prompt hook"
    for line in lines[2:4] + lines[5:7]:
        assert "not installed" in line and str(path) in line


def test_remove_finds_no_keyfence_hook_in_another_programs_exec_form_hook(tmp_path, monkeypatch, capsys):
    path = foreign_exec_settings(tmp_path)
    before = path.read_bytes()
    monkeypatch.setattr(hooks, "settings_path", lambda project=False, cwd=None: path)
    from keyfence import cli
    assert cli.main(["install-hooks", "claude-code", "--remove"]) == 0
    assert f"No keyfence hook in {path}." in capsys.readouterr().out
    assert path.read_bytes() == before


@pytest.mark.parametrize("stale", [
    "/old/venv/bin/keyfence",
    "C:\\old\\Scripts\\keyfence.exe",
    "C:\\old\\Scripts\\keyfence.EXE",
    "C:\\old\\shims\\keyfence.BAT",
    "/old/My Projects/keyfence",
    "/old/venv/bin/keyfence hook claude-code",
    "",
], ids=["path", "exe", "upper-case-exe", "bat-launcher", "spaces", "shell-form-command", "no-command"])
def test_install_repairs_and_uninstall_removes_its_own_exec_form_entry_beside_another_programs(tmp_path, stale):
    binary = tmp_path / "bin" / "keyfence"
    old = {"type": "command", "command": stale, "args": ["hook", "claude-code"], "timeout": 10}
    foreign_tool = {"matcher": "Bash", "hooks": [FOREIGN_EXEC]}
    foreign_prompt = {"hooks": [FOREIGN_EXEC]}
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [foreign_tool, {"matcher": "Read", "hooks": [old]}],
        "UserPromptSubmit": [foreign_prompt, {"hooks": [old]}],
    }}))
    assert hooks.install(path, str(binary))
    data = json.loads(path.read_text())
    repaired = dict(old, command=str(binary), onFailure="block")
    assert data["hooks"]["PreToolUse"] == [foreign_tool, {"matcher": hooks.HOOK_MATCHER, "hooks": [repaired]}]
    assert data["hooks"]["UserPromptSubmit"] == [foreign_prompt, {"hooks": [repaired]}]
    assert not hooks.install(path, str(binary))
    assert hooks.uninstall(path).hook
    assert json.loads(path.read_text()) == {"hooks": {"PreToolUse": [foreign_tool], "UserPromptSubmit": [foreign_prompt]}}


@pytest.mark.parametrize("command", ["/opt/tools/kf-wrapper", "wrapper.sh hook claude-code"])
def test_a_second_install_with_the_same_command_adds_no_second_entry_whatever_its_file_name(tmp_path, command):
    path = foreign_exec_settings(tmp_path)
    assert hooks.install(path, command)
    written = path.read_bytes()
    assert not hooks.install(path, command)
    assert path.read_bytes() == written
    assert hook_commands(path) == {"PreToolUse": [FOREIGN_EXEC["command"], command],
                                   "UserPromptSubmit": [FOREIGN_EXEC["command"], command]}


def test_install_repairs_an_entry_that_already_calls_the_command_it_installs_whatever_its_file_name(tmp_path):
    command = "/opt/tools/kf-wrapper"
    old = {"type": "command", "command": command, "args": ["hook", "claude-code"], "timeout": 10}
    other_use = {"matcher": "Write", "hooks": [{"type": "command", "command": command, "args": ["audit"]}]}
    foreign_tool = {"matcher": "Bash", "hooks": [FOREIGN_EXEC]}
    foreign_prompt = {"hooks": [FOREIGN_EXEC]}
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [foreign_tool, other_use, {"matcher": "Read", "hooks": [old]}],
        "UserPromptSubmit": [foreign_prompt, {"hooks": [old]}],
    }}))
    assert hooks.install(path, command)
    data = json.loads(path.read_text())
    repaired = dict(old, onFailure="block")
    assert data["hooks"]["PreToolUse"] == [foreign_tool, other_use, {"matcher": hooks.HOOK_MATCHER, "hooks": [repaired]}]
    assert data["hooks"]["UserPromptSubmit"] == [foreign_prompt, {"hooks": [repaired]}]
    assert not hooks.install(path, command)


def test_install_moves_a_hook_that_already_calls_the_command_it_installs_out_of_a_shared_entry(tmp_path):
    command = "/opt/tools/kf-wrapper"
    old = {"type": "command", "command": command, "args": ["hook", "claude-code"], "timeout": 10}
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [FOREIGN_EXEC, old]}],
        "UserPromptSubmit": [{"hooks": [FOREIGN_EXEC, old]}],
    }}))
    assert hooks.install(path, command)
    data = json.loads(path.read_text())
    own = dict(old, onFailure="block")
    assert data["hooks"]["PreToolUse"] == [{"matcher": "Bash", "hooks": [FOREIGN_EXEC]},
                                          {"matcher": hooks.HOOK_MATCHER, "hooks": [own]}]
    assert data["hooks"]["UserPromptSubmit"] == [{"hooks": [FOREIGN_EXEC, own]}]
    assert not hooks.install(path, command)


def test_uninstall_leaves_an_entry_whose_command_has_another_file_name_and_removes_the_deny_rules(tmp_path):
    command = "/opt/tools/kf-wrapper"
    path = tmp_path / "settings.json"
    assert hooks.install(path, command)
    result = hooks.uninstall(path)
    assert not result.hook and result.rules == len(hooks.DENY_RULES)
    assert hook_commands(path) == {"PreToolUse": [command], "UserPromptSubmit": [command]}
    assert "permissions" not in json.loads(path.read_text())


def test_installed_exec_form_command_actually_spawns(tmp_path):
    try:
        exe = hooks.keyfence_path()
    except ValueError:
        pytest.skip("keyfence console script not installed in this environment")
    path = tmp_path / "settings.json"
    assert hooks.install(path, exe)
    hook = json.loads(path.read_text())["hooks"]["UserPromptSubmit"][0]["hooks"][0]
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "clean text"})
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=str(ROOT))
    done = subprocess.run([hook["command"], *hook["args"]], input=payload,
                          capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 0 and done.stdout == ""


def test_install_and_uninstall_merge_with_existing_settings(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]}]}}))
    assert hooks.install(path)
    assert not hooks.install(path)
    data = json.loads(path.read_text())
    assert data["model"] == "opus"
    assert len(data["hooks"]["PreToolUse"]) == 2
    assert data["hooks"]["PreToolUse"][1]["hooks"][0]["command"] == hooks.HOOK_COMMAND
    assert data["hooks"]["PreToolUse"][1]["matcher"] == hooks.HOOK_MATCHER
    assert data["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"] == "block"
    assert "UserPromptSubmit" in data["hooks"]
    assert data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == hooks.HOOK_COMMAND
    assert data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"] == 10
    assert data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["onFailure"] == "block"
    assert "matcher" not in data["hooks"]["UserPromptSubmit"][0]
    assert set(hooks.DENY_RULES) <= set(data["permissions"]["deny"])
    result = hooks.uninstall(path)
    assert result.changed and result.hook and result.rules == len(hooks.DENY_RULES) and result.unrecorded == []
    assert not hooks.uninstall(path).changed
    data = json.loads(path.read_text())
    assert len(data["hooks"]["PreToolUse"]) == 1
    assert "UserPromptSubmit" not in data.get("hooks", {})
    assert "permissions" not in data


def test_install_keeps_foreign_deny_rules_and_fills_missing_ones(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"permissions": {"deny": ["Bash(rm -rf *)", hooks.DENY_RULES[0]]}}))
    assert hooks.install(path)
    deny = json.loads(path.read_text())["permissions"]["deny"]
    assert deny[0] == "Bash(rm -rf *)" and deny.count(hooks.DENY_RULES[0]) == 1
    assert set(hooks.DENY_RULES) <= set(deny)
    record = tmp_path / "keyfence-deny-rules.json"
    assert hooks.DENY_RULES[0] not in json.loads(record.read_text())
    assert hooks.uninstall(path).changed
    assert json.loads(path.read_text())["permissions"]["deny"] == ["Bash(rm -rf *)", hooks.DENY_RULES[0]]
    assert not record.exists()


def test_uninstall_without_record_removes_the_hook_but_keeps_every_deny_rule(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"permissions": {"deny": ["Read(./.env)", "Bash(rm -rf *)"]}}))
    assert hooks.install(path)
    (tmp_path / "keyfence-deny-rules.json").unlink()
    before = json.loads(path.read_text())["permissions"]["deny"]
    result = hooks.uninstall(path)
    assert result.hook and result.rules == 0 and result.changed
    assert result.unrecorded == [rule for rule in before if rule in hooks.DENY_RULES]
    assert "Read(./.env)" in result.unrecorded and "Bash(rm -rf *)" not in result.unrecorded
    data = json.loads(path.read_text())
    assert "hooks" not in data and data["permissions"]["deny"] == before
    again = hooks.uninstall(path)
    assert not again.changed and again.unrecorded == result.unrecorded
    assert json.loads(path.read_text())["permissions"]["deny"] == before


def test_uninstall_force_removes_every_keyfence_shaped_rule_and_any_recorded_one(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"permissions": {"deny": ["Read(./.env)", "Bash(rm -rf *)"]}}))
    assert hooks.install(path)
    (tmp_path / "keyfence-deny-rules.json").unlink()
    result = hooks.uninstall(path, force=True)
    assert result.hook and result.rules == len(hooks.DENY_RULES) and result.unrecorded == []
    assert json.loads(path.read_text()) == {"permissions": {"deny": ["Bash(rm -rf *)"]}}
    assert not hooks.uninstall(path, force=True).changed
    record = tmp_path / "keyfence-deny-rules.json"
    path.write_text(json.dumps({"permissions": {"deny": ["Read(./old-rule)", "Bash(rm -rf *)", hooks.DENY_RULES[3]]}}))
    record.write_text(json.dumps(["Read(./old-rule)"]))
    result = hooks.uninstall(path, force=True)
    assert result.rules == 2 and not result.hook
    assert json.loads(path.read_text()) == {"permissions": {"deny": ["Bash(rm -rf *)"]}}
    assert not record.exists()


def test_uninstall_preserves_user_hooks_sharing_keyfence_entries(tmp_path):
    path = tmp_path / "settings.json"
    user_pre_hook = {"type": "command", "command": "/usr/local/bin/audit-bash-calls"}
    user_prompt_hook = {"type": "command", "command": "echo prompt-audit"}
    mixed_pre = {
        "matcher": "Bash",
        "timeout": 42,
        "hooks": [
            {"type": "command", "command": hooks.HOOK_COMMAND},
            user_pre_hook,
        ],
    }
    mixed_prompt = {
        "matcher": "submit",
        "otherField": "preserve me",
        "hooks": [
            {"type": "command", "command": hooks.HOOK_COMMAND},
            user_prompt_hook,
        ],
    }
    keyfence_only_pre = {
        "matcher": "Read",
        "hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}],
    }
    keyfence_only_prompt = {
        "hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}],
    }
    path.write_text(json.dumps({
        "model": "opus",
        "hooks": {
            "PreToolUse": [mixed_pre, keyfence_only_pre],
            "UserPromptSubmit": [mixed_prompt, keyfence_only_prompt],
        },
    }))

    assert hooks.install(path)
    result = hooks.uninstall(path)

    assert result.hook and result.rules == len(hooks.DENY_RULES)
    data = json.loads(path.read_text())
    assert data["model"] == "opus"
    assert data["hooks"]["PreToolUse"] == [{
        "matcher": "Bash",
        "timeout": 42,
        "hooks": [user_pre_hook],
    }]
    assert data["hooks"]["UserPromptSubmit"] == [{
        "matcher": "submit",
        "otherField": "preserve me",
        "hooks": [user_prompt_hook],
    }]
    assert not hooks.uninstall(path).changed


def test_uninstall_removes_only_keyfence_prompt_hooks(tmp_path):
    path = tmp_path / "settings.json"
    foreign = {"matcher": "Read", "hooks": [{"type": "command", "command": "echo foreign"}]}
    path.write_text(json.dumps({"hooks": {"UserPromptSubmit": [foreign, {"hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}]}]}}))
    assert hooks.install(path)
    result = hooks.uninstall(path)
    assert result.hook and result.rules == len(hooks.DENY_RULES) and result.changed
    data = json.loads(path.read_text())
    assert data["hooks"]["UserPromptSubmit"] == [foreign]
    assert not hooks.uninstall(path).changed


def test_run_hook_reads_stdin_as_utf8_not_the_locale(home, monkeypatch):
    # The reproduction emulates a Western Windows install: the pipe's text
    # decoding is cp1252, where the emoji's 0x8D byte is undefined.
    # ensure_ascii=False keeps the emoji as UTF-8 bytes, as an agent writes it.
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo 👍"}},
                         ensure_ascii=False).encode("utf-8")
    monkeypatch.setattr(hooks.sys, "stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="cp1252"))
    assert hooks.run_hook(stderr=io.StringIO()) == 0
    # And the text after the emoji still reaches the decision: a sensitive
    # command behind it is blocked, so a lossy decode cannot pass silently.
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo 👍 && cat .env"}},
                         ensure_ascii=False).encode("utf-8")
    monkeypatch.setattr(hooks.sys, "stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="cp1252"))
    assert hooks.run_hook(stderr=io.StringIO()) == 2


def test_run_hook_refuses_stdin_that_is_not_utf8(home, monkeypatch, capsys):
    monkeypatch.setattr(hooks.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"\xff\xfe{}"), encoding="utf-8"))
    assert hooks.run_hook() == 2
    assert "could not read the tool call" in capsys.readouterr().err


def test_uninstall_removes_both_pretooluse_and_prompt(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}]}],
                                           "UserPromptSubmit": [{"hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}]}]}}))
    assert hooks.install(path)
    result = hooks.uninstall(path)
    assert result.hook and result.rules == len(hooks.DENY_RULES) and result.changed
    data = json.loads(path.read_text())
    assert "hooks" not in data


@pytest.mark.parametrize("data, section", [
    ([], "does not hold a JSON object"),
    ({"hooks": []}, "hooks in"),
    ({"permissions": []}, "permissions in"),
    ({"hooks": {"PreToolUse": {"x": 1}}}, "hooks.PreToolUse in"),
    ({"hooks": {"UserPromptSubmit": "x"}}, "hooks.UserPromptSubmit in"),
    ({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}]}]},
      "permissions": {"deny": {"a": 1}}}, "permissions.deny in"),
])
@pytest.mark.parametrize("action", [hooks.install, hooks.uninstall])
def test_a_settings_section_of_the_wrong_type_stops_install_and_remove_before_any_write(tmp_path, action, data, section):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match=re.escape(section)):
        action(path)
    assert json.loads(path.read_text()) == data
    assert not (tmp_path / "keyfence-deny-rules.json").exists()


def test_a_user_prompt_submit_entry_of_the_wrong_type_is_left_in_place_by_install_and_remove(tmp_path):
    path = tmp_path / "settings.json"
    foreign = ["x", {"hooks": "y"}, {"hooks": ["z"]}]
    path.write_text(json.dumps({"hooks": {"UserPromptSubmit": foreign}}))
    assert hooks.install(path)
    assert not hooks.install(path)
    data = json.loads(path.read_text())
    assert data["hooks"]["UserPromptSubmit"][:3] == foreign
    assert hooks._is_ours(data["hooks"]["UserPromptSubmit"][3])
    assert hooks.uninstall(path).hook
    assert json.loads(path.read_text())["hooks"] == {"UserPromptSubmit": foreign}


@pytest.mark.parametrize("entry, key", [
    ("x", "hooks.PreToolUse[1] in"),
    ({"hooks": "y"}, "hooks.PreToolUse[1].hooks in"),
    ({"matcher": "Read"}, "hooks.PreToolUse[1].hooks in"),
    ({"matcher": "Read", "hooks": [None, "z"]}, "hooks.PreToolUse[1].hooks[0] in"),
])
@pytest.mark.parametrize("action", [hooks.install, hooks.uninstall])
def test_a_pre_tool_use_entry_claude_code_cannot_load_stops_install_and_remove_before_any_write(tmp_path, action,
                                                                                                entry, key):
    path = tmp_path / "settings.json"
    ours = {"matcher": hooks.HOOK_MATCHER, "hooks": [{"type": "command", "command": hooks.HOOK_COMMAND}]}
    path.write_text(json.dumps({"hooks": {"PreToolUse": [ours, entry]}}))
    before = path.read_bytes()
    with pytest.raises(ValueError, match=re.escape(key)):
        action(path)
    assert path.read_bytes() == before
    assert not (tmp_path / "keyfence-deny-rules.json").exists()


def test_added_rules_record_is_none_when_missing_or_unreadable(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    assert hooks._added_rules(path) is None
    for content in ("garbage", "[1, 2]", '{"a": 1}', '"text"'):
        record.write_text(content)
        assert hooks._added_rules(path) is None
    record.write_text('["Read(./x)"]')
    assert hooks._added_rules(path) == ["Read(./x)"]
    record.write_text("garbage")
    path.write_text(json.dumps({"permissions": {"deny": [hooks.DENY_RULES[0], "Bash(rm -rf *)"]}}))
    result = hooks.uninstall(path)
    assert not result.changed and result.unrecorded == [hooks.DENY_RULES[0]]
    assert json.loads(path.read_text())["permissions"]["deny"] == [hooks.DENY_RULES[0], "Bash(rm -rf *)"]
    assert record.read_text() == "garbage"
    assert hooks.install(path)
    assert json.loads(record.read_text()) == sorted(hooks.DENY_RULES[1:])


def test_install_merges_new_rules_into_an_existing_record(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    assert hooks.install(path)
    data = json.loads(path.read_text())
    data["permissions"]["deny"].remove(hooks.DENY_RULES[2])
    path.write_text(json.dumps(data))
    assert hooks.install(path)
    assert json.loads(record.read_text()) == sorted(hooks.DENY_RULES)
    assert hooks.uninstall(path).rules == len(hooks.DENY_RULES)
    assert json.loads(path.read_text()) == {}


def test_every_deny_rule_names_a_tool_claude_code_checks_paths_against():
    assert all(rule.startswith(("Read(", "Edit(")) for rule in hooks.DENY_RULES)
    assert {f"Edit(!{name})" for name in hooks.SAFE_ENV_NAMES} <= set(hooks.DENY_RULES)


def test_install_drops_the_stale_notebookedit_rules_it_recorded_and_keeps_a_user_written_one(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    stale = list(hooks.STALE_DENY_RULES)
    path.write_text(json.dumps({"permissions": {"deny": ["Bash(rm -rf *)", *stale]}}))
    record.write_text(json.dumps(stale[1:]))
    assert hooks.install(path)
    deny = json.loads(path.read_text())["permissions"]["deny"]
    assert deny[:2] == ["Bash(rm -rf *)", stale[0]] and set(hooks.DENY_RULES) <= set(deny)
    assert not set(stale[1:]) & set(deny)
    assert json.loads(record.read_text()) == sorted(hooks.DENY_RULES)
    assert not hooks.install(path)
    assert hooks.uninstall(path, force=True).rules == len(hooks.DENY_RULES) + 1
    assert json.loads(path.read_text()) == {"permissions": {"deny": ["Bash(rm -rf *)"]}}


def test_install_drops_recorded_stale_rules_when_every_current_rule_is_already_there(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    reads = [rule for rule in hooks.DENY_RULES if rule.startswith("Read(")]
    edits = [rule for rule in hooks.DENY_RULES if rule.startswith("Edit(")]
    stale = list(hooks.STALE_DENY_RULES)
    assert hooks.install(path)
    data = json.loads(path.read_text())
    data["permissions"]["deny"] = [*reads, *stale, *edits]
    path.write_text(json.dumps(data))
    record.write_text(json.dumps(reads + stale))
    assert hooks.install(path)
    assert json.loads(path.read_text())["permissions"]["deny"] == reads + edits
    assert json.loads(record.read_text()) == sorted(reads)


def test_install_forgets_recorded_stale_rules_the_user_already_took_out(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    path.write_text(json.dumps({"permissions": {"deny": list(hooks.DENY_RULES)}}))
    record.write_text(json.dumps(list(hooks.STALE_DENY_RULES)))
    hooks.install(path)
    assert json.loads(path.read_text())["permissions"]["deny"] == list(hooks.DENY_RULES)
    assert json.loads(record.read_text()) == []


def test_a_migrated_deny_block_keeps_each_edit_carve_out_after_the_rule_it_cancels(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    stale = list(hooks.STALE_DENY_RULES)
    path.write_text(json.dumps({"permissions": {"deny": stale}}))
    record.write_text(json.dumps(stale))
    assert hooks.install(path)
    deny = json.loads(path.read_text())["permissions"]["deny"]
    assert not _the_deny_block_refuses_a_path(deny, ".env.example", "Edit")
    assert _the_deny_block_refuses_a_path(deny, ".env.production", "Edit")


def test_install_without_a_record_leaves_stale_rules_that_remove_still_reports(tmp_path):
    path = tmp_path / "settings.json"
    reads = [rule for rule in hooks.DENY_RULES if rule.startswith("Read(")]
    stale = list(hooks.STALE_DENY_RULES)
    path.write_text(json.dumps({"permissions": {"deny": reads + stale}}))
    assert hooks.install(path)
    result = hooks.uninstall(path)
    assert result.rules == len(hooks.DENY_RULES) - len(reads)
    assert result.unrecorded == reads + stale


def test_install_keeps_a_deny_entry_that_is_not_a_string_and_still_drops_stale_rules(tmp_path):
    path = tmp_path / "settings.json"
    record = tmp_path / "keyfence-deny-rules.json"
    stale = list(hooks.STALE_DENY_RULES)
    path.write_text(json.dumps({"permissions": {"deny": [{"a": 1}, *stale]}}))
    record.write_text(json.dumps(stale))
    assert hooks.install(path)
    assert json.loads(path.read_text())["permissions"]["deny"] == [{"a": 1}, *hooks.DENY_RULES]


def test_install_creates_file_and_uninstall_cleans_empty_sections(tmp_path):
    path = tmp_path / "settings.json"
    assert hooks.install(path)
    assert hooks.uninstall(path).changed
    assert json.loads(path.read_text()) == {}
    missing = hooks.uninstall(tmp_path / "missing.json")
    assert not missing.changed and missing.unrecorded == []


@pytest.mark.parametrize("force", [False, True])
def test_uninstall_keeps_a_deny_entry_that_is_not_a_string(tmp_path, force):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"permissions": {"deny": [{"a": 1}, ["b"]]}}))
    assert hooks.install(path)
    result = hooks.uninstall(path, force=force)
    assert result.rules == len(hooks.DENY_RULES) and result.unrecorded == []
    assert json.loads(path.read_text()) == {"permissions": {"deny": [{"a": 1}, ["b"]]}}


def test_settings_path(tmp_path, monkeypatch):
    monkeypatch.setattr(hooks.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    assert hooks.settings_path(project=False) == tmp_path / ".claude" / "settings.json"
    assert hooks.settings_path(project=True, cwd=tmp_path / "proj") == tmp_path / "proj" / ".claude" / "settings.json"


def test_settings_path_follows_claude_config_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(hooks.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    config = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    assert hooks.settings_path(project=False) == config / "settings.json"
    # The project scope stays inside the project even with the variable set.
    assert hooks.settings_path(project=True, cwd=tmp_path / "proj") == tmp_path / "proj" / ".claude" / "settings.json"
    # An empty value is the same as unset.
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "  ")
    assert hooks.settings_path(project=False) == tmp_path / "home" / ".claude" / "settings.json"
    # expanduser resolves ~ from the environment (HOME on POSIX, USERPROFILE
    # on Windows), not from Path.home, so both have to point at the fake home.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "~/cc")
    assert hooks.settings_path(project=False) == tmp_path / "home" / "cc" / "settings.json"


def test_install_writes_into_claude_config_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(hooks.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    config = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    assert hooks.install(hooks.settings_path(project=False))
    assert (config / "settings.json").exists()
    assert not (tmp_path / "home" / ".claude" / "settings.json").exists()


def _secret() -> str:
    return "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"


def test_prompt_clean(home, capsys):
    from keyfence import prompt
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello world"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "" and err.getvalue() == ""


def test_prompt_redact_mode_blocks(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: redact\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["decision"] == "block"
    assert data["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert data["hookSpecificOutput"]["suppressOriginalPrompt"] is True
    assert "openai-api-key" in data["reason"]
    assert "sk…Uv" in data["reason"]
    assert "prompt was not sent" in data["reason"]
    assert "transcript" in data["reason"]
    assert "rotated" in data["reason"]
    assert _secret() not in captured.out + captured.err + err.getvalue()


def test_prompt_placeholder_mode_blocks(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: placeholder\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["decision"] == "block"
    assert "openai-api-key" in data["reason"]
    assert _secret() not in captured.out + captured.err + err.getvalue()


def test_prompt_block_mode_blocks(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: block\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["decision"] == "block"
    assert "openai-api-key" in data["reason"]
    assert _secret() not in captured.out + captured.err + err.getvalue()


def test_prompt_many_findings_are_capped_in_the_reason(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: redact\n")
    keys = "\n".join(f"key{i}: sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St{i:02d}" for i in range(6))
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": keys})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert "and 1 more" in data["reason"]


def test_prompt_audit_mode_logs(home, write_config, capsys):
    import stat
    from keyfence import prompt
    write_config("mode: audit\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and err.getvalue() == ""
    audit_log = home / "audit.log"
    assert audit_log.exists()
    if os.name != "nt":  # Windows chmod only toggles the write bit
        assert stat.S_IMODE(audit_log.stat().st_mode) == 0o600
    lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["host"] == "claude-code:prompt"
    assert entry["path"] == ""
    assert entry["mode"] == "audit"
    assert entry["count"] == 1
    assert entry["findings"][0]["kind"] == "openai-api-key"
    assert entry["findings"][0]["preview"] == _secret()[:2] + "…" + _secret()[-2:] + f" ({len(_secret())} chars)"
    assert entry["findings"][0]["key"] is None
    assert _secret() not in lines[0]


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\u0085"])
def test_prompt_audit_entry_with_a_separator_in_a_finding_key_stays_one_ascii_line(home, write_config, separator):
    from keyfence import prompt
    write_config("mode: audit\n")
    text = json.dumps({f"note{separator}x": f"token: {_secret()}"}, ensure_ascii=False)
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": text})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    logged = (home / "audit.log").read_text(encoding="utf-8")
    lines = logged.splitlines()
    assert len(lines) == 1
    assert lines[0].isascii()
    assert json.loads(lines[0])["findings"][0]["key"] == f"note{separator}x"


def test_prompt_block_mode_also_logs(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: block\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    lines = (home / "audit.log").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["mode"] == "block"
    assert entry["count"] == 1
    assert _secret() not in lines[0]


def test_prompt_block_mode_survives_an_unwritable_audit_log(home, write_config, capsys):
    from keyfence import prompt
    (home / "blocker").write_text("")  # a file where the audit dir should be: mkdir fails even as root
    write_config(f"mode: block\naudit_log: {home / 'blocker' / 'audit.log'}\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {_secret()}"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert data["hookSpecificOutput"]["suppressOriginalPrompt"] is True
    assert "could not write audit log" in err.getvalue()
    assert _secret() not in err.getvalue()


def test_prompt_audit_mode_logs_suppressed(home, write_config, capsys):
    from keyfence import prompt
    write_config(f"mode: audit\nignore_values: [{_secret()}]\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit",
                          "prompt": f"token: {_secret()} and sk-proj-Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    entry = json.loads((home / "audit.log").read_text(encoding="utf-8").strip())
    assert entry["count"] >= 1
    assert entry["suppressed"] == 1


def test_prompt_audit_mode_canary_label(home, write_config, capsys):
    from keyfence import prompt
    from keyfence.vault import Vault
    write_config("mode: audit\n")
    canary = "canary-secret-value-for-testing-123456"
    Vault().add_canary(canary, "test-label")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"token: {canary}"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    audit_log = home / "audit.log"
    lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
    entry = json.loads(lines[0])
    assert entry["findings"][0]["kind"] == "canary"
    assert entry["findings"][0]["label"] == "test-label"
    assert canary not in lines[0]


def test_prompt_broken_config_blocks(home, capsys):
    from keyfence import prompt
    (home / "config.yaml").write_text("mode: bogus\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert data["hookSpecificOutput"]["suppressOriginalPrompt"] is True
    assert "configuration failed to load" in data["reason"]
    assert "invalid mode" in data["reason"]


def test_prompt_invalid_yaml_config_blocks(home, capsys):
    from keyfence import prompt
    (home / "config.yaml").write_text("mode: [unclosed\n")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert "configuration failed to load" in data["reason"]
    assert "while parsing" in data["reason"]  # the YAML error itself, not just the prefix


def test_prompt_broken_vault_blocks(home, capsys):
    from keyfence import prompt
    from keyfence.vault import DEFAULT_DIR
    (DEFAULT_DIR / "vault.json").write_text("not a vault")
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert "not a valid keyfence vault" in data["reason"]


def test_prompt_pasted_block_scanned(home, write_config, capsys):
    from keyfence import prompt
    write_config("mode: redact\n")
    secret = _secret()
    prompt_text = f'<pasted_content id="a1b2c3">\ntoken: {secret}\n</pasted_content id="a1b2c3">'
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": prompt_text})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert "openai-api-key" in data["reason"]
    assert secret not in data["reason"]


def test_prompt_unreadable_input(home, capsys):
    from keyfence import prompt
    payload = "not json"
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 2
    assert "could not read the input" in err.getvalue()
    assert capsys.readouterr().out == ""


def test_prompt_missing_prompt_field(home, capsys):
    from keyfence import prompt
    payload = json.dumps({"hook_event_name": "UserPromptSubmit"})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and err.getvalue() == ""


def test_prompt_empty_prompt_field(home, capsys):
    from keyfence import prompt
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": ""})
    err = io.StringIO()
    assert prompt.run(io.StringIO(payload), err) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and err.getvalue() == ""


def test_prompt_crash_blocks(home, monkeypatch, capsys):
    from keyfence import prompt
    def crash(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(prompt, "scan_report", crash)
    payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello"})
    assert prompt.run(io.StringIO(payload), io.StringIO()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["decision"] == "block"
    assert data["hookSpecificOutput"]["suppressOriginalPrompt"] is True
    assert "guard crashed" in data["reason"]
    assert "RuntimeError" in data["reason"]


def test_find_executable_skips_the_current_directory_and_relative_path_entries(clone, monkeypatch):
    real = clone.plant(clone.bin, "tool", "real")
    clone.plant(clone.repo, "tool", "planted")
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "repo", str(clone.bin)]))
    assert clone.same(hooks.find_executable("tool"), real)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(clone.repo.parent / "missing")]))
    assert hooks.find_executable("tool") is None


def test_resolve_command_returns_the_path_entry_and_keeps_explicit_paths(clone):
    real = clone.plant(clone.bin, "tool", "real")
    clone.plant(clone.repo, "tool", "planted")
    resolved = hooks.resolve_command(["tool", "--flag"])
    assert clone.same(resolved[0], real) and resolved[1:] == ["--flag"]
    explicit = [os.path.join(".", "tool"), "x"]
    assert hooks.resolve_command(explicit) == explicit
    clone.plant(clone.repo, "other", "planted")
    with pytest.raises(FileNotFoundError, match="other not found on PATH"):
        hooks.resolve_command(["other"])


def test_keyfence_path_finds_the_install_scheme_scripts_folder(tmp_path, monkeypatch):
    # Windows system and `--user` installs put keyfence.exe in a Scripts folder
    # that is neither beside python.exe nor on PATH (issue #173).
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    exe = scripts / "keyfence.exe"
    exe.write_text("")
    monkeypatch.setattr(hooks.sys, "executable", str(tmp_path / "python.exe"))
    monkeypatch.setattr(hooks.sysconfig, "get_paths", lambda *a, **k: {"scripts": str(scripts)})
    monkeypatch.setattr(hooks, "find_executable", lambda _name: None)
    assert hooks.keyfence_path() == str(exe)


def test_keyfence_path_prefers_the_scheme_folder_over_path(tmp_path, monkeypatch):
    # The scheme folder belongs to the running interpreter, so it outranks PATH.
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    exe = scripts / "keyfence"
    exe.write_text("")
    monkeypatch.setattr(hooks.sys, "executable", str(tmp_path / "python.exe"))
    monkeypatch.setattr(hooks.sysconfig, "get_paths", lambda *a, **k: {"scripts": str(scripts)})
    monkeypatch.setattr(hooks, "find_executable", lambda _name: str(tmp_path / "elsewhere" / "keyfence"))
    assert hooks.keyfence_path() == str(exe)


def test_keyfence_path_prefers_the_interpreter_folder_over_the_scheme(tmp_path, monkeypatch):
    bindir = tmp_path / "interp"
    bindir.mkdir()
    near = bindir / "keyfence"
    near.write_text("")
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    (scripts / "keyfence").write_text("")
    monkeypatch.setattr(hooks.sys, "executable", str(bindir / "python"))
    monkeypatch.setattr(hooks.sysconfig, "get_paths", lambda *a, **k: {"scripts": str(scripts)})
    assert hooks.keyfence_path() == str(near)


def test_keyfence_path_never_picks_a_keyfence_from_the_current_directory(clone, monkeypatch):
    monkeypatch.setattr(hooks.sys, "executable", str(clone.repo.parent / "python"))
    monkeypatch.setattr(hooks.sysconfig, "get_paths", lambda *a, **k: {})
    clone.plant(clone.repo, "keyfence", "planted")
    with pytest.raises(ValueError, match="keyfence not found"):
        hooks.keyfence_path()
    real = clone.plant(clone.bin, "keyfence", "real")
    assert clone.same(hooks.keyfence_path(), real)


def _settings_with_a_non_ascii_command(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"statusLine": {"command": "echo 'Olá ✓ ←'"}}, ensure_ascii=False),
                    encoding="utf-8")
    return path


def test_install_and_uninstall_keep_non_ascii_text_whatever_the_locale(tmp_path):
    path = _settings_with_a_non_ascii_command(tmp_path)
    script = (
        "import json, sys; from pathlib import Path; from keyfence import hooks;"
        f"p = Path({str(path)!r}); hooks.install(p); hooks.uninstall(p)"
    )
    env = dict(os.environ, LC_ALL="en_US.ISO8859-1", PYTHONUTF8="0", PYTHONPATH=str(_REPO_ROOT))
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, env=env)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert json.loads(path.read_text(encoding="utf-8"))["statusLine"]["command"] == "echo 'Olá ✓ ←'"


def test_a_settings_file_with_a_byte_order_mark_installs(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"statusLine": {"command": "echo 'Olá'"}},
                                                  ensure_ascii=False).encode("utf-8"))
    hooks.install(path)
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    assert "permissions" in data
    assert data["statusLine"]["command"] == "echo 'Olá'"


@pytest.mark.parametrize("field", ["path", "glob"])
def test_a_grep_path_or_glob_that_is_not_a_string_is_read_as_text(field):
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", field: 7}}) is None
    assert hooks.decide({"tool_name": "Grep", "tool_input": {"pattern": "x", field: [1, 2]}}) is None
