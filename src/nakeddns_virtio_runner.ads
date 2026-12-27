------------------------------------------------------------------------------
--  NakedDNS_Virtio_Runner — Live VirtIO-Net Driver Binding                 --
--  License: Apache-2.0 | SPARK_Mode => On | Zero Heap                      --
--                                                                          --
--  Directly binds NakedDNS_NIC_Loop to NakedCore.Drivers.Virtio.Net        --
--  (x86_64 and aarch64 bare-metal split-ring DMA driver).                  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with NakedCore;
with NakedCore.Networking; use NakedCore.Networking;
with NakedDNS_Store;
with NakedDNS_NIC_Loop;

package NakedDNS_Virtio_Runner is

   --  Discover VirtIO-Net PCI/MMIO device, initialize the NIC, bind UDP :53,
   --  and seed the returned MAC address into NakedDNS_NIC_Loop.
   procedure Start
     (Eng       : out NakedDNS_NIC_Loop.NIC_Engine;
      Local_IP  : IPv4_Address;
      Mask      : IPv4_Address;
      Gateway   : IPv4_Address;
      RL_Burst  : Positive := 64;
      RL_Refill : Positive := 32;
      Status    : out NakedCore.Status_Code);

   --  Poll VirtIO-Net RX ring once, run ARP/ICMP/DNS dispatch, and transmit
   --  any reply frame directly through the VirtIO-Net TX ring.
   procedure Step_Once
     (Eng     : in out NakedDNS_NIC_Loop.NIC_Engine;
      Store   : in out NakedDNS_Store.Record_Store;
      Now_Sec : Unsigned_64;
      Handled : out Boolean;
      Status  : out NakedCore.Status_Code);

end NakedDNS_Virtio_Runner;
