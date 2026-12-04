### AnyKernel3 Ramdisk Mod Script
## cepheus (Xiaomi 9 / SM8150) - Android 17 (A17 / A17 GSI)
## Linux 4.14.357-openela + BakaSU v4.2.0-rc3 + SUSFS

properties() { '
kernel.string=BakaSU-cepheus-4.14.357-A17-r9
do.devicecheck=0
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=cepheus
device.name2=cepheuscn
device.name3=cepheus_eea
device.name4=
device.name5=
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; }

boot_attributes() {
set_perm_recursive 0 0 755 644 $RAMDISK/*;
set_perm_recursive 0 0 750 750 $RAMDISK/init* $RAMDISK/sbin;
}

# Xiaomi 9 (cepheus / SM8150): A-only, boot partition, dtbo kept untouched
BLOCK=/dev/block/bootdevice/by-name/boot;
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;

. tools/ak3-core.sh;

dump_boot;
write_boot;
