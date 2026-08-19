import unittest
import xml.etree.ElementTree as ET
import pathlib
import tempfile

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


def suite():
    # Test cases involving live migration sorted in alphabetical order.
    testcases = [
        LibvirtTests.test_migration_simple_read_write,
    ]

    suite = unittest.TestSuite()
    for testcaseMethod in testcases:
        suite.addTest(LibvirtTests(testcaseMethod.__name__))
    return suite


runner = unittest.TextTestRunner()
if not runner.run(suite()).wasSuccessful():
    raise Exception("Test Run unsuccessful")
