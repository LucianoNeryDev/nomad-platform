"""Provisioning fixtures: exact gates, disabled timers, no installs."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/headscale_recurring_backup"


def read(path):
    return (ROLE / path).read_text()


class Provisioning(unittest.TestCase):
    def test_plays_target_one_host_and_require_literal_confirmations(self):
        source = (ROOT / "playbooks/headscale-recurring-source.yml").read_text()
        collector = (ROOT / "playbooks/headscale-recurring-collector.yml").read_text()
        self.assertIn("hosts: headscale_servers[0]", source)
        self.assertIn("headscale_recurring_side: source", source)
        self.assertIn("hosts: headscale_backup_stores[0]", collector)
        self.assertIn("headscale_recurring_side: collector", collector)
        main = read("tasks/main.yml")
        self.assertIn("ansible_play_hosts_all == [inventory_hostname]", main)
        self.assertIn("headscale_recurring_source_host", main)
        self.assertIn("headscale_recurring_collector_host", main)
        self.assertIn("provision-headscale-recurring-source-disabled", main)
        self.assertIn("provision-headscale-recurring-collector-disabled", main)
        for gate in ("effective_sshd_environment_and_shell_startup", "readonly_sqlite_wal",
                     "no_active_swap", "private_noswap_tmpfs_and_sigkill_teardown", "real_age_integration",
                     "administrator_entries_preserved", "notifier_deferred_activation_blocked"):
            self.assertIn(gate, main)

    def test_timers_are_disabled_and_stopped_and_never_cascade(self):
        main = read("tasks/main.yml")
        self.assertIn("enabled: false", main)
        self.assertIn("state: stopped", main)
        self.assertNotIn("notify:", main)
        service = read("templates/service.j2")
        self.assertIn("TimeoutStartSec=", service)
        self.assertNotIn("RuntimeMaxSec", service)
        self.assertNotIn("OnFailure=", service)
        timer = read("templates/timer.j2")
        self.assertIn("Persistent=true", timer)
        self.assertIn("RandomizedDelaySec", timer)

    def test_no_package_install_or_download_tasks(self):
        tasks = read("tasks/main.yml") + read("tasks/source.yml") + read("tasks/collector.yml") + read("tasks/initialize.yml")
        for forbidden in ("ansible.builtin.apt", "ansible.builtin.dnf", "ansible.builtin.yum",
                          "ansible.builtin.get_url", "ansible.builtin.unarchive", "ansible.builtin.pip",
                          "ansible.builtin.package", "ansible.builtin.apt_repository", "community.general"):
            self.assertNotIn(forbidden, tasks)

    def test_initial_state_uses_explicit_utc_not_controller_local_time(self):
        template = read("templates/initial-state.json.j2")
        self.assertIn("lookup('pipe', 'date -u +%Y-%m-%dT%H:%M:%SZ')", template)
        # Controller-local gathered facts must never become a durable stamp.
        self.assertNotIn("ansible_date_time", template)
        for path in ("templates/source.json.j2", "templates/reader.json.j2",
                     "templates/collector.json.j2"):
            self.assertNotIn("ansible_date_time", read(path))

    def test_role_never_generates_credentials_or_activation(self):
        tasks = read("tasks/main.yml") + read("tasks/source.yml") + read("tasks/collector.yml") + read("tasks/initialize.yml")
        for forbidden in ("ssh-keygen", "age-keygen", "state: started", "enabled: true"):
            self.assertNotIn(forbidden, tasks)

    def test_role_never_installs_any_activation_artifact(self):
        # Inspect every task/template, not only the currently imported tasks.
        for path in (*ROLE.joinpath("tasks").rglob("*.yml"), *ROLE.joinpath("templates").rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text()
            for name in ("activation.json", "activation-source.json", "activation-collector.json"):
                with self.subTest(path=path.name, artifact=name):
                    self.assertNotRegex(text, r"(?:dest|src):[^\n]*" + name.replace(".", r"\."))
                    self.assertNotEqual(path.name, name + ".j2")
                    if path.suffix == ".yml":
                        for task in text.split("\n- name:"):
                            if name in task:
                                # The filenames may appear ONLY in a read-only
                                # stat gate, including templated path/loop tasks.
                                self.assertIn("ansible.builtin.stat:", task)
                                for module in ("copy", "template", "file", "command", "shell", "lineinfile"):
                                    self.assertNotIn("ansible.builtin." + module + ":", task)
            self.assertNotIn('schema=headscale-backup-activation', text)
            self.assertNotIn('"schema": "headscale-backup-activation"', text)

    def test_disabled_provisioning_refuses_legacy_and_both_per_side_artifacts(self):
        main = read("tasks/main.yml")
        gate = main.split("- name: Refuse activation artifact", 1)[1].split("- name: Prepare source-only", 1)[0]
        self.assertIn('path: "{{ item }}"', gate)
        self.assertIn("follow: false", gate)
        for name in ("activation.json", "activation-source.json", "activation-collector.json"):
            self.assertIn("- /etc/headscale-backup/" + name, gate)
        self.assertIn("register: headscale_recurring_activation", gate)
        self.assertIn("that: not item.stat.exists", gate)
        self.assertIn('loop: "{{ headscale_recurring_activation.results }}"', gate)


if __name__ == "__main__":
    unittest.main()
