------------------------------------------------------------------------------
--  NakedDNS_Store — Implementation                                         --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedDNS_Store is

   function Is_Expired
     (R       : DNS_Record;
      Now_Sec : Unsigned_64) return Boolean
   is
     (R.Expires_At /= 0 and then Now_Sec >= R.Expires_At);

   procedure Clear_Record (R : out DNS_Record) is
   begin
      R :=
        (Kind       => Rec_None,
         Name       => Empty_Name,
         TTL_Sec    => 60,
         Expires_At => 0,
         IPv4       => (others => 0),
         IPv6       => (others => 0),
         Txt_Len    => 0,
         Txt        => (others => 0));
   end Clear_Record;

   procedure Init
     (S         : out Record_Store;
      Max_RAM_B : Unsigned_64)
   is
   begin
      for C in Slab.Chunk_Index loop
         for L in Slab.Local_Index loop
            Clear_Record (S.Records (C) (L));
         end loop;
      end loop;
      Slab.Init_Slab
        (A          => S.Alloc,
         Slot_Bytes => 256,
         Max_RAM_B  => Max_RAM_B);
   end Init;

   function Compute_Expiry
     (TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64) return Unsigned_64
   is
   begin
      if TTL_Sec = 0 then
         return 0;
      elsif Unsigned_64'Last - Now_Sec < Unsigned_64 (TTL_Sec) then
         return Unsigned_64'Last;
      else
         return Now_Sec + Unsigned_64 (TTL_Sec);
      end if;
   end Compute_Expiry;

   procedure Upsert_A
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Addr    : IPv4_Bytes;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean)
   is
   begin
      Handle := Slab.Null_Handle;
      Ok     := False;
      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         return;
      end if;

      Slab.Alloc_Slot (S.Alloc, Owner, Handle, Ok);
      if not Ok then
         return;
      end if;

      Clear_Record (S.Records (Handle.Chunk_Idx) (Handle.Local_Idx));
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Kind       := Rec_A;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Name       := Name;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).TTL_Sec    := TTL_Sec;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Expires_At :=
        Compute_Expiry (TTL_Sec, Now_Sec);
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).IPv4       := Addr;
   end Upsert_A;

   procedure Upsert_AAAA
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Addr    : IPv6_Bytes;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean)
   is
   begin
      Handle := Slab.Null_Handle;
      Ok     := False;
      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         return;
      end if;

      Slab.Alloc_Slot (S.Alloc, Owner, Handle, Ok);
      if not Ok then
         return;
      end if;

      Clear_Record (S.Records (Handle.Chunk_Idx) (Handle.Local_Idx));
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Kind       := Rec_AAAA;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Name       := Name;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).TTL_Sec    := TTL_Sec;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Expires_At :=
        Compute_Expiry (TTL_Sec, Now_Sec);
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).IPv6       := Addr;
   end Upsert_AAAA;

   procedure Upsert_TXT
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Txt     : DNS_Buffer;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean)
   is
   begin
      Handle := Slab.Null_Handle;
      Ok     := False;
      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         return;
      end if;

      Slab.Alloc_Slot (S.Alloc, Owner, Handle, Ok);
      if not Ok then
         return;
      end if;

      Clear_Record (S.Records (Handle.Chunk_Idx) (Handle.Local_Idx));
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Kind       := Rec_TXT;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Name       := Name;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).TTL_Sec    := TTL_Sec;
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Expires_At :=
        Compute_Expiry (TTL_Sec, Now_Sec);
      S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Txt_Len    := Txt'Length;
      for I in 0 .. Txt'Length - 1 loop
         S.Records (Handle.Chunk_Idx) (Handle.Local_Idx).Txt (1 + I) :=
           Txt (Txt'First + I);
      end loop;
   end Upsert_TXT;

   procedure Remove
     (S      : in out Record_Store;
      Handle : Slab.Slab_Handle;
      Freed  : out Boolean)
   is
   begin
      Freed := False;
      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         return;
      end if;

      if Slab.Is_Valid_Handle (S.Alloc, Handle) then
         Clear_Record (S.Records (Handle.Chunk_Idx) (Handle.Local_Idx));
      end if;
      Slab.Free_Slot (S.Alloc, Handle, Freed);
   end Remove;

   procedure Resolve
     (S       : in out Record_Store;
      Query   : DNS_Query;
      Now_Sec : Unsigned_64;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural;
      Hit     : out Boolean)
   is
      Freed : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Hit     := False;

      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         Build_Error_Response (Query, RCode_NXDomain, Out_Buf, Out_Len);
         return;
      end if;

      for C in Slab.Chunk_Index loop
         pragma Loop_Invariant (Slab.Slab_Well_Formed (S.Alloc) and then S.Alloc.Initialized);
         if S.Alloc.Dir (C).Allocated then
            for L in Slab.Local_Index loop
               pragma Loop_Invariant (Slab.Slab_Well_Formed (S.Alloc) and then S.Alloc.Initialized);
               if S.Alloc.Meta (C) (L).In_Use then
                  declare
                     R : constant DNS_Record := S.Records (C) (L);
                  begin
                     if Is_Expired (R, Now_Sec) then
                        Clear_Record (S.Records (C) (L));
                        Slab.Free_Slot
                          (S.Alloc,
                           (Valid      => True,
                            Chunk_Idx  => C,
                            Local_Idx  => L,
                            Generation => S.Alloc.Meta (C) (L).Generation),
                           Freed);
                     elsif Names_Equal (R.Name, Query.QName) then
                        if Query.QType = Type_A and then R.Kind = Rec_A then
                           Build_A_Response
                             (Query, R.IPv4, R.TTL_Sec, Out_Buf, Out_Len);
                           Hit := True;
                           return;
                        elsif Query.QType = Type_AAAA
                          and then R.Kind = Rec_AAAA
                        then
                           Build_AAAA_Response
                             (Query, R.IPv6, R.TTL_Sec, Out_Buf, Out_Len);
                           Hit := True;
                           return;
                        elsif Query.QType = Type_TXT
                          and then R.Kind = Rec_TXT
                          and then R.Txt_Len <= Max_TXT_Len
                        then
                           Build_TXT_Response
                             (Query,
                              R.Txt (1 .. R.Txt_Len),
                              R.TTL_Sec,
                              Out_Buf,
                              Out_Len);
                           Hit := True;
                           return;
                        end if;
                     end if;
                  end;
               end if;
            end loop;
         end if;
      end loop;

      Build_Error_Response (Query, RCode_NXDomain, Out_Buf, Out_Len);
   end Resolve;

   procedure Reap_Expired
     (S       : in out Record_Store;
      Now_Sec : Unsigned_64;
      Reaped  : out Natural)
   is
      Freed : Boolean;
   begin
      Reaped := 0;
      if not S.Alloc.Initialized or else not Slab.Slab_Well_Formed (S.Alloc) then
         return;
      end if;

      for C in Slab.Chunk_Index loop
         pragma Loop_Invariant (Slab.Slab_Well_Formed (S.Alloc) and then S.Alloc.Initialized);
         if S.Alloc.Dir (C).Allocated then
            for L in Slab.Local_Index loop
               pragma Loop_Invariant (Slab.Slab_Well_Formed (S.Alloc) and then S.Alloc.Initialized);
               if S.Alloc.Meta (C) (L).In_Use
                 and then Is_Expired (S.Records (C) (L), Now_Sec)
               then
                  Clear_Record (S.Records (C) (L));
                  Slab.Free_Slot
                    (S.Alloc,
                     (Valid      => True,
                      Chunk_Idx  => C,
                      Local_Idx  => L,
                      Generation => S.Alloc.Meta (C) (L).Generation),
                     Freed);
                  if Freed and then Reaped < Natural'Last then
                     Reaped := Reaped + 1;
                  end if;
               end if;
            end loop;
         end if;
      end loop;
   end Reap_Expired;

   function Get_Stats (S : Record_Store) return Store_Stats is
   begin
      return
        (Active_Records   => S.Alloc.Active_Slots,
         Allocated_Chunks => S.Alloc.Alloc_Chunks,
         Peak_Chunks      => S.Alloc.Peak_Chunks,
         Reclaimed_Chunks => S.Alloc.Reclaimed,
         Allocated_Bytes  => Slab.Allocated_Bytes (S.Alloc));
   end Get_Stats;

end NakedDNS_Store;
