------------------------------------------------------------------------------
--  NakedDNS_Virtio_Runner — Implementation                                 --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with NakedCore.Drivers.Virtio.Net;

package body NakedDNS_Virtio_Runner is

   use type NakedCore.Status_Code;

   procedure Start
     (Eng       : out NakedDNS_NIC_Loop.NIC_Engine;
      Local_IP  : IPv4_Address;
      Mask      : IPv4_Address;
      Gateway   : IPv4_Address;
      RL_Burst  : Positive := 64;
      RL_Refill : Positive := 32;
      Status    : out NakedCore.Status_Code)
   is
      MAC : NakedCore.Drivers.Virtio.Net.MAC_Bytes := (others => 0);
      Cfg : Static_IPv4_Config;
   begin
      NakedCore.Drivers.Virtio.Net.Discover_And_Initialize (MAC, Status);
      Cfg :=
        (Local_MAC   => (for I in 1 .. 6 => MAC (I)),
         Local_IP    => Local_IP,
         Subnet_Mask => Mask,
         Gateway_IP  => Gateway);

      if Status /= NakedCore.Status_OK then
         Eng := (Cfg => Cfg, others => <>);
         return;
      end if;

      NakedDNS_NIC_Loop.Init
        (Eng       => Eng,
         Cfg       => Cfg,
         RL_Burst  => RL_Burst,
         RL_Refill => RL_Refill,
         Status    => Status);
   end Start;

   procedure Step_Once
     (Eng     : in out NakedDNS_NIC_Loop.NIC_Engine;
      Store   : in out NakedDNS_Store.Record_Store;
      Now_Sec : Unsigned_64;
      Handled : out Boolean;
      Status  : out NakedCore.Status_Code)
   is
      RX_Frame  : Frame_Buffer := (others => 0);
      RX_Len    : Natural := 0;
      TX_Frame  : Frame_Buffer := (others => 0);
      TX_Len    : Frame_Length := 0;
      Received  : Boolean := False;
      Has_Reply : Boolean := False;
   begin
      Handled := False;
      Status  := NakedCore.Status_OK;

      NakedDNS_NIC_Loop.Tick (Eng, Store, Now_Sec);

      if not NakedCore.Drivers.Virtio.Net.Is_Ready then
         Status := NakedCore.Status_Not_Initialized;
         return;
      end if;

      NakedCore.Drivers.Virtio.Net.Poll_Receive (RX_Frame, RX_Len, Received);
      if not Received or else RX_Len = 0 then
         return;
      end if;

      Handled := True;
      NakedDNS_NIC_Loop.Process_RX_Frame
        (Eng       => Eng,
         Store     => Store,
         In_Frame  => RX_Frame,
         In_Len    => RX_Len,
         Now_Sec   => Now_Sec,
         Out_Frame => TX_Frame,
         Out_Len   => TX_Len,
         Has_Reply => Has_Reply);

      if Has_Reply and then TX_Len > 0 then
         NakedCore.Drivers.Virtio.Net.Transmit (TX_Frame, TX_Len, Status);
      end if;
   end Step_Once;

end NakedDNS_Virtio_Runner;
