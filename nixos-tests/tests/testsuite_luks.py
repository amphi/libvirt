import unittest
import xml.etree.ElementTree as ET
import pathlib
import tempfile
import time
import json

# Following import statement allows for proper python IDE support and proper
# nix build support. The duplicate listing of imported functions is a bit
# unfortunate, but it seems to be the best compromise. This way the python IDE
# support works out of the box in VSCode and IntelliJ without requiring
# additional IDE configuration.
try:
    from ..test_helper.test_helper import (  # type: ignore
        LibvirtTestsBase,
        initialComputeVMSetup,
        initialControllerVMSetup,
        ssh,
        wait_for_ssh,
    )
except Exception:
    from test_helper import (
        LibvirtTestsBase,
        initialComputeVMSetup,
        initialControllerVMSetup,
        ssh,
        wait_for_ssh,
    )

# pyright: reportPossiblyUnboundVariable=false

# Following is required to allow proper linting of the python code in IDEs.
# Because certain functions like start_all() and certain objects like computeVM
# or other machines are added by Nix, we need to provide certain stub objects
# in order to allow the IDE to lint the python code successfully.
if "start_all" not in globals():
    from ..test_helper.test_helper.nixos_test_stubs import (  # type: ignore
        QemuMachine,
        computeVM,
        controllerVM,
        start_all,
    )

SECRET_UUID = "f52a81b2-424e-490c-823d-6bd4235bc572"
SECRET_KEY = "luks-test-passphrase"

DOMAIN_UUID = "4eb6319a-4302-4407-9a56-802fc7e6a422"

VOLUME_PATH = "/var/lib/libvirt/storage-pools/nfs-share/luks-data.img"

DOMAIN_XML_PATH = "/run/luks-domain.xml"
SECRET_XML_PATH = "/run/luks-secret.xml"
DISK_XML_PATH = "/run/luks-disk.xml"
KEY_PATH = "/run/luks-test.key"

SOCKET_PATH = f"/run/libvirt/ch/{DOMAIN_UUID}-vdb-luks-vhost-blk.sock"

PID_PATH = f"/run/libvirt/ch/{DOMAIN_UUID}-vdb-luks-vhost-blk.pid"

MAPPING_NAME = f"libvirt-{DOMAIN_UUID}-vdb"

MARKER = "LUKS_VHOST_BLK_TEST_4711"
MARKER_SECTOR = 2048


def write_xml(
    root: ET.Element,
    output: pathlib.Path,
) -> pathlib.Path:
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(
        output,
        encoding="utf-8",
        xml_declaration=True,
    )
    return output


def shared_mem_xml(source: pathlib.Path, output_dir: pathlib.Path) -> pathlib.Path:
    tree = ET.parse(source)
    root = tree.getroot()

    memory_backing = root.find("memoryBacking")
    if memory_backing is None:
        memory_backing = ET.SubElement(root, "memoryBacking")

    access = memory_backing.find("access")
    if access is None:
        ET.SubElement(memory_backing, "access", mode="shared")
    else:
        access.set("mode", "shared")

    output = output_dir / "domain-luks.xml"
    return write_xml(tree.getroot(), output)


def secret_xml(output_dir: pathlib.Path) -> pathlib.Path:
    secret = ET.Element("secret", ephemeral="no", private="yes")

    uuid_element = ET.SubElement(secret, "uuid")
    uuid_element.text = SECRET_UUID

    description = ET.SubElement(secret, "description")
    description.text = "luks-vhost-blk integration test"

    usage = ET.SubElement(secret, "usage", type="volume")

    volume = ET.SubElement(usage, "volume")
    volume.text = VOLUME_PATH

    output = output_dir / "secret.xml"
    return write_xml(secret, output)


def disk_xml(output_dir: pathlib.Path) -> pathlib.Path:
    disk = ET.Element("disk", type="file", device="disk")

    ET.SubElement(
        disk, "driver", name="luks-vhost-blk", type="raw", queues="1", queue_size="128"
    )

    ET.SubElement(disk, "source", file=VOLUME_PATH)
    ET.SubElement(disk, "target", dev="vdb", bus="virtio")

    encryption = ET.SubElement(disk, "encryption", format="luks2")

    ET.SubElement(encryption, "secret", type="passphrase", uuid=SECRET_UUID)

    return write_xml(
        disk,
        output_dir / "luks-disk.xml",
    )


def generate_and_copy_xml(sender: QemuMachine, receiver: QemuMachine) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        output_dir = pathlib.Path(tmp)
        source_domain = output_dir / "domain-chv.xml"

        sender.copy_from_machine("/etc/domain-chv.xml", str(output_dir))
        domain = shared_mem_xml(source_domain, output_dir)
        secret = secret_xml(output_dir)
        disk = disk_xml(output_dir)

        sender.copy_from_host(str(domain), DOMAIN_XML_PATH)
        sender.copy_from_host(str(secret), SECRET_XML_PATH)
        sender.copy_from_host(str(disk), DISK_XML_PATH)
        receiver.copy_from_host(str(secret), SECRET_XML_PATH)


def install_secret(machine: QemuMachine) -> None:
    machine.wait_for_unit("virtsecretd.socket")

    machine.succeed(f"install -m 0600 /dev/null {KEY_PATH}")
    machine.succeed(f"printf %s '{SECRET_KEY}' > /run/luks-test.key")

    machine.succeed(f"virsh --connect secret:///system secret-define {SECRET_XML_PATH}")
    machine.succeed(
        f"virsh --connect secret:///system secret-set-value {SECRET_UUID} --file /run/luks-test.key --plain"
    )
    machine.succeed(
        f"virsh --connect secret:///system secret-dumpxml {SECRET_UUID} | grep -q '<uuid>{SECRET_UUID}</uuid>'"
    )


def create_encrypted_data_image(machine: QemuMachine) -> None:
    machine.succeed("test -c /dev/mapper/control")
    machine.succeed("test -c /dev/loop-control")

    machine.succeed("rm -f /nfs-root/luks-data.img")
    machine.succeed("truncate -s 128M /nfs-root/luks-data.img")

    machine.succeed(
        f"cryptsetup luksFormat --type luks2 --batch-mode --key-file {KEY_PATH} /nfs-root/luks-data.img"
    )
    machine.succeed(
        "cryptsetup luksDump /nfs-root/luks-data.img | grep -q 'Version:[[:space:]]*2'"
    )

    preflight_mapping = f"{MAPPING_NAME}-preflight"

    machine.succeed(
        f"cryptsetup --debug open "
        f"--type luks2 "
        f"--key-file {KEY_PATH} "
        f"{VOLUME_PATH} "
        f"{preflight_mapping}"
    )
    machine.succeed(f"cryptsetup close {preflight_mapping}")

    machine.succeed("chmod 0666 /nfs-root/luks-data.img")


def backend_is_running(machine: QemuMachine) -> bool:
    return machine.execute("pgrep -x luks-vhost-blk")[0] == 0


def backend_is_stopped(machine: QemuMachine) -> bool:
    return not backend_is_running(machine)


class LibvirtTests(LibvirtTestsBase):  # type: ignore
    def __init__(self, methodName):
        super().__init__(methodName, controllerVM, computeVM)

    @classmethod
    def setUpClass(cls):
        start_all()
        initialControllerVMSetup(controllerVM)
        initialComputeVMSetup(computeVM)

        generate_and_copy_xml(controllerVM, computeVM)

        install_secret(controllerVM)
        install_secret(computeVM)

        create_encrypted_data_image(controllerVM)

        controllerVM.succeed(f"rm -f {KEY_PATH}")
        computeVM.succeed(f"rm -f {KEY_PATH}")

    def test_migration_simple_read_write(self):
        """Verify LUKS-backed disk data and backend ownership across migration.

        Write and read a marker before live migration, confirm that the
        luks-vhost-blk backend moves from the source to the destination, and
        read the same marker through the migrated guest.
        """
        controllerVM.succeed(f"virsh define {DOMAIN_XML_PATH}")
        controllerVM.succeed(f"virsh attach-device testvm {DISK_XML_PATH} --config")

        controllerVM.succeed("virsh start testvm")
        wait_for_ssh(controllerVM)

        ssh(
            controllerVM,
            f"printf '%s\\n' '{MARKER}' | "
            f"dd of=/dev/vdb bs=512 seek={MARKER_SECTOR} conv=notrunc status=none",
        )

        marker = (
            ssh(
                controllerVM,
                f"dd if=/dev/vdb bs=512 skip={MARKER_SECTOR} count=1 status=none",
            )
            .partition("\n")[0]
            .strip()
        )

        self.assertEqual(marker, MARKER)

        self.assertTrue(backend_is_running(controllerVM))
        self.assertTrue(backend_is_stopped(computeVM))

        controllerVM.succeed(
            "virsh migrate --domain testvm --desturi ch+tcp://computeVM/session --persistent --live --p2p --parallel --parallel-connections 4"
        )

        wait_for_ssh(computeVM)

        self.assertTrue(backend_is_stopped(controllerVM))
        self.assertTrue(backend_is_running(computeVM))

        marker = (
            ssh(
                computeVM,
                f"dd if=/dev/vdb bs=512 skip={MARKER_SECTOR} count=1 status=none",
            )
            .partition("\n")[0]
            .strip()
        )

        self.assertEqual(marker, MARKER)

    def test_migration_fio(self):
        """Verify LUKS-backed disk integrity under live-migration write load.

        Run a sustained fio random-write workload with CRC32C verification
        metadata, confirm that writes progress across migration, stop fio
        gracefully to save its state, and verify the completed writes on the
        destination for data corruption.
        """
        FIO_STATE_DIR = "/run/fio-migration-state"
        FIO_WRITE_RESULT = "/run/fio-migration-write.json"
        FIO_VALIDATE_RESULT = "/run/fio-migration-verify.json"
        FIO_WRITE_SERVICE = "fio-migration-write"
        FIO_WRITE_CMD = " ".join(
            [
                "fio",
                "--name=migration-load",
                "--filename=/dev/vdb",
                "--thread=1",
                "--ioengine=io_uring",
                "--direct=1",
                "--rw=randwrite",
                "--bs=4k",
                "--iodepth=32",
                "--size=64M",
                "--time_based=1",
                "--runtime=365d",
                "--verify=crc32c",
                "--do_verify=0",
                "--verify_state_save=1",
                "--randseed=12345",
                f"--aux-path={FIO_STATE_DIR}",
                "--output-format=json",
                f"--output={FIO_WRITE_RESULT}",
            ]
        )
        FIO_VALIDATE_CMD = " ".join(
            [
                "fio",
                "--name=migration-load",
                "--filename=/dev/vdb",
                "--thread=1",
                "--ioengine=io_uring",
                "--direct=1",
                "--rw=randwrite",
                "--bs=4k",
                "--iodepth=32",
                "--size=64M",
                "--verify=crc32c",
                "--verify_only=1",
                "--verify_state_load=1",
                "--verify_fatal=1",
                "--randseed=12345",
                f"--aux-path={FIO_STATE_DIR}",
                "--output-format=json",
                f"--output={FIO_VALIDATE_RESULT}",
            ]
        )

        def fio_write_bytes(machine: QemuMachine) -> int:
            output = ssh(
                machine,
                "pid=$(systemctl show "
                f"--property=MainPID --value {FIO_WRITE_SERVICE}.service); "
                'test "$pid" -gt 0; '
                "awk '/^write_bytes:/ { print $2 }' /proc/$pid/io",
                ping_check=False,
                verbose=False,
            )
            return int(output.strip())

        def wait_for_fio_progress(
            machine: QemuMachine,
            minimum: int,
            timeout: int = 30,
        ) -> int:
            deadline = time.monotonic() + timeout
            last_value = minimum

            while time.monotonic() < deadline:
                try:
                    last_value = fio_write_bytes(machine)
                    if last_value > minimum:
                        return last_value
                except (RuntimeError, ValueError):
                    pass

                time.sleep(0.2)

            service_state = ssh(
                machine,
                "systemctl show "
                "--property=ActiveState "
                "--property=Result "
                "--property=ExecMainStatus "
                f"{FIO_WRITE_SERVICE}.service",
                verbose=False,
            )

            raise RuntimeError(
                f"fio made no progress within {timeout} seconds:\n{service_state}"
            )

        def read_fio_result(machine: QemuMachine, path: str):
            output = ssh(machine, f"cat {path}")
            json_start = output.find("{")

            if json_start == -1:
                raise RuntimeError(f"fio produced no JSON in {path}:\n{output}")

            try:
                result, _ = json.JSONDecoder().raw_decode(output[json_start:])
            except json.JSONDecodeError as error:
                raise RuntimeError(
                    f"fio produced invalid JSON in {path}:\n{output}"
                ) from error

            if not isinstance(result, dict):
                raise RuntimeError(
                    f"fio produced an unexpected JSON value in {path}: {result!r}"
                )

            return result

        controllerVM.succeed(f"virsh define {DOMAIN_XML_PATH}")
        controllerVM.succeed(f"virsh attach-device testvm {DISK_XML_PATH} --config")

        controllerVM.succeed("virsh start testvm")
        wait_for_ssh(controllerVM)

        ssh(controllerVM, f"mkdir {FIO_STATE_DIR}")
        ssh(
            controllerVM,
            "systemd-run "
            f"--unit={FIO_WRITE_SERVICE} "
            "--property=Type=exec "
            "--property=KillSignal=SIGINT "
            "--property=SuccessExitStatus=128 "
            "--property=TimeoutStopSec=30s "
            f"-- {FIO_WRITE_CMD}",
        )

        service_status = ssh(
            controllerVM, f"systemctl is-active {FIO_WRITE_SERVICE}.service"
        ).strip()
        self.assertEqual(
            service_status,
            "active",
            f"fio service is not active before migration, status: {service_status}",
        )
        writes_before_migration = wait_for_fio_progress(controllerVM, 0)
        self.assertGreater(
            writes_before_migration, 0, "fio makes no progress before migration"
        )

        controllerVM.succeed(
            "virsh migrate "
            "--domain testvm "
            "--desturi ch+tcp://computeVM/session "
            "--persistent "
            "--live "
            "--p2p "
            "--parallel "
            "--parallel-connections 4"
        )

        wait_for_ssh(computeVM)
        service_status = ssh(
            computeVM, f"systemctl is-active {FIO_WRITE_SERVICE}.service"
        ).strip()
        self.assertEqual(
            service_status,
            "active",
            f"fio service is not active after migration, status: {service_status}",
        )
        writes_after_migration = wait_for_fio_progress(
            computeVM, writes_before_migration
        )
        self.assertGreater(
            writes_after_migration,
            writes_before_migration,
            "fio made no progress during migration",
        )

        service_state = ssh(
            computeVM,
            f"systemctl stop {FIO_WRITE_SERVICE}.service; "
            "stop_status=$?; "
            'printf "StopStatus=%s\\n" "$stop_status"; '
            "systemctl show "
            "--property=ActiveState "
            "--property=Result "
            "--property=ExecMainStatus "
            f"{FIO_WRITE_SERVICE}.service",
            ping_check=False,
            verbose=False,
        )
        print(service_state)
        self.assertIn(
            "StopStatus=0",
            service_state,
            f"failed to stop fio service:\n{service_state}",
        )
        self.assertIn(
            "ActiveState=inactive",
            service_state,
            f"fio service did not become inactive:\n{service_state}",
        )
        self.assertIn(
            "Result=success",
            service_state,
            f"fio service did not stop successfully:\n{service_state}",
        )

        ssh(
            computeVM,
            f"ls {FIO_STATE_DIR}/*-verify.state >/dev/null",
        )

        write_result = read_fio_result(computeVM, FIO_WRITE_RESULT)

        self.assertTrue(write_result["jobs"], "fio produced no write job result")
        self.assertEqual(
            write_result["jobs"][0]["error"],
            0,
            "fio reported a write error",
        )
        self.assertGreater(
            write_result["jobs"][0]["write"]["io_bytes"],
            0,
            "fio completed without writing data",
        )

        # ssh() raises RuntimeError if fio exits nonzero. With verify_fatal=1,
        # any checksum mismatch therefore fails the test immediately.
        ssh(computeVM, FIO_VALIDATE_CMD)

        validation_result = read_fio_result(computeVM, FIO_VALIDATE_RESULT)

        self.assertTrue(
            validation_result["jobs"],
            "fio produced no validation job result",
        )
        self.assertEqual(
            validation_result["jobs"][0]["error"],
            0,
            "fio detected data corruption after migration",
        )


def suite():
    # Test cases involving live migration sorted in alphabetical order.
    testcases = [
        LibvirtTests.test_migration_simple_read_write,
        LibvirtTests.test_migration_fio
    ]

    suite = unittest.TestSuite()
    for testcaseMethod in testcases:
        suite.addTest(LibvirtTests(testcaseMethod.__name__))
    return suite


runner = unittest.TextTestRunner()
if not runner.run(suite()).wasSuccessful():
    raise Exception("Test Run unsuccessful")
