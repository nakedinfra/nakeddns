------------------------------------------------------------------------------
--  NakedDNS_Wire — Body (SPARK_Mode => On, Zero Heap, Pointer-Loop Proof)  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedDNS_Wire is

   function To_Lower (B : DNS_Byte) return DNS_Byte is
     (if B in Character'Pos ('A') .. Character'Pos ('Z') then B + 32 else B);

   function Read_U16 (B : DNS_Buffer; Pos : Positive) return Unsigned_16 is
     (Shift_Left (Unsigned_16 (B (Pos)), 8) or Unsigned_16 (B (Pos + 1)))
     with Pre => B'Last >= 1 and then Pos >= B'First and then Pos <= B'Last - 1;

   procedure Write_U16 (Val : Unsigned_16; B : in out DNS_Buffer; Pos : Positive)
     with Pre => B'Last >= 1 and then Pos >= B'First and then Pos <= B'Last - 1
   is
   begin
      B (Pos)     := DNS_Byte (Shift_Right (Val, 8) and 16#FF#);
      B (Pos + 1) := DNS_Byte (Val and 16#FF#);
   end Write_U16;

   procedure Write_U32 (Val : Unsigned_32; B : in out DNS_Buffer; Pos : Positive)
     with Pre => B'Last >= 3 and then Pos >= B'First and then Pos <= B'Last - 3
   is
   begin
      B (Pos)     := DNS_Byte (Shift_Right (Val, 24) and 16#FF#);
      B (Pos + 1) := DNS_Byte (Shift_Right (Val, 16) and 16#FF#);
      B (Pos + 2) := DNS_Byte (Shift_Right (Val, 8) and 16#FF#);
      B (Pos + 3) := DNS_Byte (Val and 16#FF#);
   end Write_U32;

   function Make_Name (S : String) return DNS_Name is
      Res : DNS_Name := Empty_Name;
   begin
      Res.Len := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (Res.Len = S'Length);
         Res.Bytes (I) := To_Lower (DNS_Byte (Character'Pos (S (S'First + (I - 1)))));
      end loop;
      return Res;
   end Make_Name;

   function Names_Equal (A, B : DNS_Name) return Boolean is
   begin
      if A.Len /= B.Len or else A.Len > Max_QName_Len then
         return False;
      end if;
      for I in 1 .. A.Len loop
         if To_Lower (A.Bytes (I)) /= To_Lower (B.Bytes (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Names_Equal;

   procedure Parse_Query
     (Pkt    : DNS_Buffer;
      Query  : out DNS_Query;
      Status : out DNS_Status)
   is
      QD_Count : Unsigned_16;
      Pos      : Natural := Header_Len + 1;
      End_Off  : Natural := 0;
      Jumps    : Natural := 0;
      Jumped   : Boolean := False;
      Out_Pos  : Natural := 0;
      Label_N  : Natural;
   begin
      Query  := (others => <>);
      Status := DNS_Bad_Packet;

      if Pkt'Length < Header_Len + 5 or else Pkt'Length > Max_DNS_Packet then
         return;
      end if;

      Query.ID    := Read_U16 (Pkt, 1);
      Query.Flags := Read_U16 (Pkt, 3);
      QD_Count    := Read_U16 (Pkt, 5);
      if QD_Count = 0 then
         return;
      end if;

      --  Decode QName with hard compression-pointer jump cap (CVE guard).
      loop
         if Pos < Pkt'First or else Pos > Pkt'Last then
            return;
         end if;
         Label_N := Natural (Pkt (Pos));

         if Label_N = 0 then
            if not Jumped then
               End_Off := Pos + 1;
            end if;
            exit;
         elsif (Pkt (Pos) and 16#C0#) = 16#C0# then
            if Pos + 1 > Pkt'Last then
               return;
            end if;
            if Jumps >= Max_Jump_Depth then
               Status := DNS_Pointer_Loop;
               return;
            end if;
            Jumps := Jumps + 1;
            if not Jumped then
               End_Off := Pos + 2;
               Jumped  := True;
            end if;
            declare
               Ptr_Off : constant Natural :=
                 Natural (Read_U16 (Pkt, Pos) and 16#3FFF#);
            begin
               if Ptr_Off + 1 > Pkt'Last then
                  return;
               end if;
               Pos := Ptr_Off + 1;
            end;
         elsif Label_N <= 63 then
            if Pos + Label_N > Pkt'Last then
               return;
            end if;
            if Out_Pos > 0 then
               if Out_Pos >= Max_QName_Len then
                  return;
               end if;
               Out_Pos := Out_Pos + 1;
               Query.QName.Bytes (Out_Pos) := DNS_Byte (Character'Pos ('.'));
            end if;
            if Out_Pos + Label_N > Max_QName_Len then
               return;
            end if;
            for I in 1 .. Label_N loop
               pragma Loop_Invariant (Out_Pos < Max_QName_Len and then Out_Pos <= Max_QName_Len - Label_N + (I - 1));
               Out_Pos := Out_Pos + 1;
               Query.QName.Bytes (Out_Pos) := To_Lower (Pkt (Pos + I));
            end loop;
            Pos := Pos + Label_N + 1;
         else
            return;
         end if;
      end loop;

      Query.QName.Len := Out_Pos;
      if End_Off = 0 or else End_Off > Pkt'Last - 3 then
         return;
      end if;
      Query.QType   := Read_U16 (Pkt, End_Off);
      Query.QClass  := Read_U16 (Pkt, End_Off + 2);
      Query.End_Pos := End_Off + 3;
      Status        := DNS_OK;
   end Parse_Query;

   procedure Encode_QName_Wire
     (Name     : DNS_Name;
      Out_Buf  : in out DNS_Buffer;
      Start    : Positive;
      Next_Pos : out Natural)
   is
      Pos       : Natural := Start;
      Lab_Start : Positive := 1;
      Lab_Len   : Natural;
   begin
      if Name.Len = 0 or else Name.Len > Max_QName_Len then
         Out_Buf (Pos) := 0;
         Next_Pos := Pos + 1;
         return;
      end if;
      for I in 1 .. Name.Len + 1 loop
         pragma Loop_Invariant (Lab_Start >= 1 and then Lab_Start <= I);
         pragma Loop_Invariant (Pos >= Start and then Pos <= Out_Buf'Last);
         if I = Name.Len + 1 or else Name.Bytes (I) = DNS_Byte (Character'Pos ('.')) then
            Lab_Len := I - Lab_Start;
            if Lab_Len = 0 or else Lab_Len > 63 or else Lab_Len > Out_Buf'Last - Pos - 1 then
               Next_Pos := 0;
               return;
            end if;
            Out_Buf (Pos) := DNS_Byte (Lab_Len);
            Pos := Pos + 1;
            for J in 0 .. Lab_Len - 1 loop
               pragma Loop_Invariant (Pos >= Start + 1 and then Pos <= Out_Buf'Last - (Lab_Len - J));
               Out_Buf (Pos) := Name.Bytes (Lab_Start + J);
               Pos := Pos + 1;
            end loop;
            Lab_Start := I + 1;
         end if;
      end loop;
      if Pos > Out_Buf'Last then
         Next_Pos := 0;
         return;
      end if;
      Out_Buf (Pos) := 0;
      Next_Pos := Pos + 1;
   end Encode_QName_Wire;

   procedure Write_Base_Header
     (Query   : DNS_Query;
      RCode   : Unsigned_8;
      ANCount : Unsigned_16;
      Out_Buf : out DNS_Buffer;
      Q_End   : out Natural)
   is
      Flags : constant Unsigned_16 := 16#8500# or Unsigned_16 (RCode and 16#0F#); -- QR=1 AA=1 RD=1
      Pos   : Natural;
   begin
      Out_Buf := (others => 0);
      Write_U16 (Query.ID, Out_Buf, 1);
      Write_U16 (Flags,    Out_Buf, 3);
      if Query.QName.Len = 0 and then RCode /= RCode_OK then
         Write_U16 (0, Out_Buf, 5); -- QDCOUNT = 0
         Write_U16 (0, Out_Buf, 7); -- ANCOUNT = 0
         Q_End := Header_Len;
         return;
      end if;
      Write_U16 (1,        Out_Buf, 5); -- QDCOUNT = 1
      Write_U16 (ANCount,  Out_Buf, 7); -- ANCOUNT
      Encode_QName_Wire (Query.QName, Out_Buf, Header_Len + 1, Pos);
      if Pos = 0 or else Pos + 3 > Out_Buf'Last then
         Q_End := Header_Len;
         return;
      end if;
      Write_U16 (Query.QType,  Out_Buf, Pos);
      Write_U16 (Query.QClass, Out_Buf, Pos + 2);
      Q_End := Pos + 3;
   end Write_Base_Header;

   procedure Build_Error_Response
     (Query   : DNS_Query;
      RCode   : Unsigned_8;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
   is
   begin
      Write_Base_Header (Query, RCode, 0, Out_Buf, Out_Len);
   end Build_Error_Response;

   procedure Build_A_Response
     (Query   : DNS_Query;
      Addr    : IPv4_Bytes;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
   is
      Q_End : Natural;
      Pos   : Positive;
   begin
      Write_Base_Header (Query, RCode_OK, 1, Out_Buf, Q_End);
      if Q_End > Out_Buf'Last - 16 then
         Out_Len := Q_End;
         return;
      end if;
      Pos := Q_End + 1;
      Write_U16 (16#C00C#, Out_Buf, Pos);      -- pointer to QNAME at offset 12
      Write_U16 (Type_A,   Out_Buf, Pos + 2);
      Write_U16 (Class_IN, Out_Buf, Pos + 4);
      Write_U32 (TTL_Sec,  Out_Buf, Pos + 6);
      Write_U16 (4,        Out_Buf, Pos + 10); -- RDLENGTH = 4
      for I in 1 .. 4 loop
         Out_Buf (Pos + 11 + I) := Addr (I);
      end loop;
      Out_Len := Pos + 15;
   end Build_A_Response;

   procedure Build_AAAA_Response
     (Query   : DNS_Query;
      Addr    : IPv6_Bytes;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
   is
      Q_End : Natural;
      Pos   : Positive;
   begin
      Write_Base_Header (Query, RCode_OK, 1, Out_Buf, Q_End);
      if Q_End > Out_Buf'Last - 28 then
         Out_Len := Q_End;
         return;
      end if;
      Pos := Q_End + 1;
      Write_U16 (16#C00C#,  Out_Buf, Pos);
      Write_U16 (Type_AAAA, Out_Buf, Pos + 2);
      Write_U16 (Class_IN,  Out_Buf, Pos + 4);
      Write_U32 (TTL_Sec,   Out_Buf, Pos + 6);
      Write_U16 (16,        Out_Buf, Pos + 10);
      for I in 1 .. 16 loop
         Out_Buf (Pos + 11 + I) := Addr (I);
      end loop;
      Out_Len := Pos + 27;
   end Build_AAAA_Response;

   procedure Build_TXT_Response
     (Query   : DNS_Query;
      Txt     : DNS_Buffer;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
   is
      Q_End : Natural;
      Pos   : Positive;
      T_Len : constant Natural := Txt'Length;
   begin
      Write_Base_Header (Query, RCode_OK, 1, Out_Buf, Q_End);
      if Q_End > Out_Buf'Last - 13 or else T_Len > Out_Buf'Last - Q_End - 13 then
         Out_Len := Q_End;
         return;
      end if;
      Pos := Q_End + 1;
      Write_U16 (16#C00C#,              Out_Buf, Pos);
      Write_U16 (Type_TXT,              Out_Buf, Pos + 2);
      Write_U16 (Class_IN,              Out_Buf, Pos + 4);
      Write_U32 (TTL_Sec,               Out_Buf, Pos + 6);
      Write_U16 (Unsigned_16 (T_Len + 1), Out_Buf, Pos + 10);
      Out_Buf (Pos + 12) := DNS_Byte (T_Len);
      for I in 0 .. T_Len - 1 loop
         Out_Buf (Pos + 13 + I) := Txt (Txt'First + I);
      end loop;
      Out_Len := Pos + 12 + T_Len;
   end Build_TXT_Response;

end NakedDNS_Wire;
