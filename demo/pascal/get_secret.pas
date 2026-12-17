{ NezhaVault 零依赖 Free Pascal (FPC) 原始二进制帧客户端示例。
  仅使用 FPC 标准单元（BaseUnix / Unix / Sockets / SysUtils），内置 SM3 与 HMAC-SM3。

  编译与用法：
    fpc -O2 demo/pascal/get_secret.pas -o/tmp/nezha-demo-pascal
    /tmp/nezha-demo-pascal testing
    /tmp/nezha-demo-pascal testing.1 --raw }

program GetSecret;

{$mode objfpc}{$H+}

uses
  BaseUnix, Unix, Sockets, SysUtils, DateUtils;

const
  REQ_MAGIC = $4E5A5631;
  RESP_MAGIC = $4E5A5231;
  OP_SECRET_GET = $11;
  TAG_NAME = $0001;
  TAG_VALUE = $0002;
  TAG_VERSION = $0003;
  FLAG_EXPLICIT = $0001;

type
  TBytes32 = array[0..31] of Byte;
  TBytes = array of Byte;

function Rotl32(X: DWord; N: Integer): DWord; inline;
var
  S: Integer;
begin
  S := N and 31;
  if S = 0 then Result := X
  else Result := (X shl S) or (X shr (32 - S));
end;

function P0(X: DWord): DWord; inline;
begin
  Result := X xor Rotl32(X, 9) xor Rotl32(X, 17);
end;

function P1(X: DWord): DWord; inline;
begin
  Result := X xor Rotl32(X, 15) xor Rotl32(X, 23);
end;

procedure PutBE16(var B: TBytes; Off: SizeInt; V: Word);
begin
  B[Off] := Byte(V shr 8);
  B[Off + 1] := Byte(V);
end;

procedure PutBE32(var B: TBytes; Off: SizeInt; V: DWord);
begin
  B[Off] := Byte(V shr 24);
  B[Off + 1] := Byte(V shr 16);
  B[Off + 2] := Byte(V shr 8);
  B[Off + 3] := Byte(V);
end;

procedure PutBE64(var B: TBytes; Off: SizeInt; V: QWord);
var
  I: Integer;
begin
  for I := 7 downto 0 do
  begin
    B[Off + I] := Byte(V);
    V := V shr 8;
  end;
end;

function ReadBE16(const B: TBytes; Off: SizeInt): Word;
begin
  Result := (Word(B[Off]) shl 8) or Word(B[Off + 1]);
end;

function ReadBE32(const B: TBytes; Off: SizeInt): DWord;
begin
  Result := (DWord(B[Off]) shl 24) or (DWord(B[Off + 1]) shl 16) or
            (DWord(B[Off + 2]) shl 8) or DWord(B[Off + 3]);
end;

function SM3(const Data: TBytes): TBytes32;
var
  H: array[0..7] of DWord;
  W: array[0..67] of DWord;
  Msg: TBytes;
  Len, Pad, Total, Off: SizeInt;
  I, J: Integer;
  A, B, C, D, E, F, G, HH, TJ, SS1, SS2, FF, GG, TT1, TT2: DWord;
begin
  H[0] := $7380166F; H[1] := $4914B2B9; H[2] := $172442D7; H[3] := $DA8A0600;
  H[4] := $A96F30BC; H[5] := $163138AA; H[6] := $E38DEE4D; H[7] := $B0FB0E4E;

  Len := Length(Data);
  Pad := (56 - ((Len + 1) mod 64) + 64) mod 64;
  Total := Len + 1 + Pad + 8;
  SetLength(Msg, Total);
  FillChar(Msg[0], Total, 0);
  if Len > 0 then Move(Data[0], Msg[0], Len);
  Msg[Len] := $80;
  PutBE64(Msg, Total - 8, QWord(Len) * 8);

  Off := 0;
  while Off < Total do
  begin
    for I := 0 to 15 do W[I] := ReadBE32(Msg, Off + I * 4);
    for J := 16 to 67 do
      W[J] := P1(W[J - 16] xor W[J - 9] xor Rotl32(W[J - 3], 15)) xor
              Rotl32(W[J - 13], 7) xor W[J - 6];
    A := H[0]; B := H[1]; C := H[2]; D := H[3];
    E := H[4]; F := H[5]; G := H[6]; HH := H[7];
    for J := 0 to 63 do
    begin
      if J < 16 then TJ := $79CC4519 else TJ := $7A879D8A;
      SS1 := Rotl32(Rotl32(A, 12) + E + Rotl32(TJ, J), 7);
      SS2 := SS1 xor Rotl32(A, 12);
      if J < 16 then
      begin
        FF := A xor B xor C;
        GG := E xor F xor G;
      end
      else
      begin
        FF := (A and B) or (A and C) or (B and C);
        GG := (E and F) or ((not E) and G);
      end;
      TT1 := FF + D + SS2 + (W[J] xor W[J + 4]);
      TT2 := GG + HH + SS1 + W[J];
      D := C; C := Rotl32(B, 9); B := A; A := TT1;
      HH := G; G := Rotl32(F, 19); F := E; E := P0(TT2);
    end;
    H[0] := H[0] xor A; H[1] := H[1] xor B; H[2] := H[2] xor C; H[3] := H[3] xor D;
    H[4] := H[4] xor E; H[5] := H[5] xor F; H[6] := H[6] xor G; H[7] := H[7] xor HH;
    Inc(Off, 64);
  end;

  for I := 0 to 7 do
  begin
    Result[I * 4 + 0] := Byte(H[I] shr 24);
    Result[I * 4 + 1] := Byte(H[I] shr 16);
    Result[I * 4 + 2] := Byte(H[I] shr 8);
    Result[I * 4 + 3] := Byte(H[I]);
  end;
end;

function HmacSM3(const Key, Data: TBytes): TBytes32;
var
  K: array[0..63] of Byte;
  KH, IH: TBytes32;
  Inner, Outer: TBytes;
  I: Integer;
begin
  FillChar(K, SizeOf(K), 0);
  if Length(Key) > 64 then
  begin
    KH := SM3(Key);
    Move(KH[0], K[0], 32);
  end
  else if Length(Key) > 0 then
    Move(Key[0], K[0], Length(Key));

  SetLength(Inner, 64 + Length(Data));
  SetLength(Outer, 96);
  for I := 0 to 63 do
  begin
    Inner[I] := K[I] xor $36;
    Outer[I] := K[I] xor $5C;
  end;
  if Length(Data) > 0 then Move(Data[0], Inner[64], Length(Data));
  IH := SM3(Inner);
  Move(IH[0], Outer[64], 32);
  Result := SM3(Outer);
end;

function HexDecode(const S: string): TBytes;
var
  I: Integer;
begin
  if (Length(S) mod 2) <> 0 then raise Exception.Create('odd hex length');
  SetLength(Result, Length(S) div 2);
  for I := 0 to Length(Result) - 1 do
    Result[I] := StrToInt('$' + Copy(S, I * 2 + 1, 2));
end;

function ReadEnvKV(const Path, Key: string): string;
var
  F: TextFile;
  Line, K, V: string;
  P: SizeInt;
begin
  Result := '';
  if not FileExists(Path) then Exit;
  AssignFile(F, Path);
  Reset(F);
  try
    while not EOF(F) do
    begin
      ReadLn(F, Line);
      Line := Trim(Line);
      if Copy(Line, 1, 7) = 'export ' then Line := Trim(Copy(Line, 8, Length(Line)));
      if (Line = '') or (Line[1] = '#') then Continue;
      P := Pos('=', Line);
      if P = 0 then Continue;
      K := Trim(Copy(Line, 1, P - 1));
      if K = Key then
      begin
        V := Trim(Copy(Line, P + 1, Length(Line)));
        if (Length(V) >= 2) and (((V[1] = '"') and (V[Length(V)] = '"')) or
           ((V[1] = '''') and (V[Length(V)] = ''''))) then
          V := Copy(V, 2, Length(V) - 2);
        Result := V;
        Exit;
      end;
    end;
  finally
    CloseFile(F);
  end;
end;

function PickCfg(const EnvFile, Key, Fallback: string): string;
begin
  Result := GetEnvironmentVariable(Key);
  if Result = '' then Result := ReadEnvKV(EnvFile, Key);
  if Result = '' then Result := Fallback;
end;

procedure ReadExact(FD: cint; var Buf: TBytes; Count: SizeInt);
var
  Got, R: ssize_t;
begin
  Got := 0;
  while Got < Count do
  begin
    R := fpRead(FD, Buf[Got], Count - Got);
    if R < 0 then
    begin
      if fpGetErrno = ESysEINTR then Continue;
      raise Exception.Create('socket read failed');
    end;
    if R = 0 then raise Exception.Create('unexpected EOF from vault');
    Inc(Got, R);
  end;
end;

procedure WriteAll(FD: cint; const Buf: TBytes);
var
  Sent, W: ssize_t;
begin
  Sent := 0;
  while Sent < Length(Buf) do
  begin
    W := fpWrite(FD, Buf[Sent], Length(Buf) - Sent);
    if W < 0 then
    begin
      if fpGetErrno = ESysEINTR then Continue;
      raise Exception.Create('socket write failed');
    end;
    Inc(Sent, W);
  end;
end;

var
  Raw: Boolean;
  KeySpec, Home, EnvFile, SockPath, DevId, CapId, CapKeyHex, Name, Principal, VStr: string;
  CapKey, Body, Hdr, Prefix, Transcript, Frame, RH, RBody, Nonce: TBytes;
  Mac: TBytes32;
  AuthType: Byte;
  Flags, Tag, TLen: Word;
  Ver, GotVer, RBLen, AuthLen: DWord;
  HasVer, Found: Boolean;
  I, Dot, RFD, FD, Off, TPos, FPos, ValOff, ValLen: SizeInt;
  Addr: TUnixSockAddr;
  ValStr: string;
begin
  Raw := False;
  KeySpec := 'testing';
  for I := 1 to ParamCount do
  begin
    if ParamStr(I) = '--raw' then Raw := True
    else if (Length(ParamStr(I)) > 0) and (ParamStr(I)[1] <> '-') then KeySpec := ParamStr(I);
  end;

  try
    Home := GetEnvironmentVariable('HOME');
    EnvFile := GetEnvironmentVariable('NEZHA_ENV');
    if EnvFile = '' then EnvFile := Home + '/.nezha/admin.env';

    SockPath := PickCfg(EnvFile, 'NEZHA_SOCKET', Home + '/.nezha/nezha.sock');
    DevId := PickCfg(EnvFile, 'NEZHA_DEV_ID', '');
    CapId := PickCfg(EnvFile, 'NEZHA_CAP_ID', PickCfg(EnvFile, 'NEZHA_ADMIN_ID', ''));
    CapKeyHex := PickCfg(EnvFile, 'NEZHA_CAP_KEY', PickCfg(EnvFile, 'NEZHA_ADMIN_KEY', ''));
    if (CapId = '') or (CapKeyHex = '') then
      raise Exception.Create('missing NEZHA_CAP_ID/NEZHA_CAP_KEY');
    CapKey := HexDecode(CapKeyHex);
    if Length(CapKey) <> 32 then raise Exception.Create('cap key must be 32 bytes');

    if DevId = '' then
    begin
      AuthType := 1;
      Principal := 'admin';
    end
    else
    begin
      AuthType := 2;
      Principal := DevId;
    end;

    Name := KeySpec;
    Ver := 0;
    HasVer := False;
    Dot := LastDelimiter('.', KeySpec);
    if Dot > 0 then
    begin
      Name := Copy(KeySpec, 1, Dot - 1);
      VStr := Copy(KeySpec, Dot + 1, Length(KeySpec));
      if (Length(VStr) > 0) and (VStr[1] = 'v') then Delete(VStr, 1, 1);
      Ver := StrToDWord(VStr);
      if (Name = '') or (Ver = 0) then raise Exception.Create('invalid key.version: ' + KeySpec);
      HasVer := True;
    end;

    if HasVer then
    begin
      Flags := FLAG_EXPLICIT;
      SetLength(Body, 4 + Length(Name) + 8);
      PutBE16(Body, 0, TAG_NAME);
      PutBE16(Body, 2, Length(Name));
      Move(Name[1], Body[4], Length(Name));
      PutBE16(Body, 4 + Length(Name), TAG_VERSION);
      PutBE16(Body, 6 + Length(Name), 4);
      PutBE32(Body, 8 + Length(Name), Ver);
    end
    else
    begin
      Flags := 0;
      SetLength(Body, 4 + Length(Name));
      PutBE16(Body, 0, TAG_NAME);
      PutBE16(Body, 2, Length(Name));
      Move(Name[1], Body[4], Length(Name));
    end;

    AuthLen := 40 + Length(Principal) + Length(CapId);
    SetLength(Hdr, 48);
    PutBE32(Hdr, 0, REQ_MAGIC);
    Hdr[4] := 1;
    Hdr[5] := OP_SECRET_GET;
    PutBE16(Hdr, 6, Flags);
    PutBE32(Hdr, 8, Length(Body));
    PutBE32(Hdr, 12, AuthLen);
    PutBE64(Hdr, 16, 1);
    PutBE64(Hdr, 24, QWord(DateTimeToUnix(Now, False)));

    SetLength(Nonce, 16);
    RFD := fpOpen('/dev/urandom', O_RdOnly);
    if RFD < 0 then raise Exception.Create('cannot open /dev/urandom');
    try
      ReadExact(RFD, Nonce, 16);
    finally
      fpClose(RFD);
    end;
    Move(Nonce[0], Hdr[32], 16);

    SetLength(Prefix, 8);
    Prefix[0] := AuthType;
    Prefix[1] := 1;
    PutBE16(Prefix, 2, Length(Principal));
    PutBE16(Prefix, 4, Length(CapId));
    PutBE16(Prefix, 6, 0);

    SetLength(Transcript, 56 + Length(Principal) + Length(CapId) + Length(Body));
    TPos := 0;
    Move(Hdr[0], Transcript[TPos], 48); Inc(TPos, 48);
    Move(Prefix[0], Transcript[TPos], 8); Inc(TPos, 8);
    Move(Principal[1], Transcript[TPos], Length(Principal)); Inc(TPos, Length(Principal));
    Move(CapId[1], Transcript[TPos], Length(CapId)); Inc(TPos, Length(CapId));
    Move(Body[0], Transcript[TPos], Length(Body));
    Mac := HmacSM3(CapKey, Transcript);

    SetLength(Frame, 48 + AuthLen + Length(Body));
    FPos := 0;
    Move(Hdr[0], Frame[FPos], 48); Inc(FPos, 48);
    Move(Prefix[0], Frame[FPos], 8); Inc(FPos, 8);
    Move(Mac[0], Frame[FPos], 32); Inc(FPos, 32);
    Move(Principal[1], Frame[FPos], Length(Principal)); Inc(FPos, Length(Principal));
    Move(CapId[1], Frame[FPos], Length(CapId)); Inc(FPos, Length(CapId));
    Move(Body[0], Frame[FPos], Length(Body));

    FD := fpSocket(AF_UNIX, SOCK_STREAM, 0);
    if FD < 0 then raise Exception.Create('socket failed');
    try
      FillChar(Addr, SizeOf(Addr), 0);
      Addr.family := AF_UNIX;
      Move(SockPath[1], Addr.path[0], Length(SockPath));
      if fpConnect(FD, @Addr, SizeOf(Addr)) <> 0 then
        raise Exception.Create('connect failed: ' + SockPath);
      WriteAll(FD, Frame);

      SetLength(RH, 32);
      ReadExact(FD, RH, 32);
      if ReadBE32(RH, 0) <> RESP_MAGIC then raise Exception.Create('bad response magic');
      if RH[5] <> 0 then raise Exception.Create('vault error status=' + IntToStr(RH[5]));
      RBLen := ReadBE32(RH, 8);
      SetLength(RBody, RBLen);
      ReadExact(FD, RBody, RBLen);
    finally
      fpClose(FD);
    end;

    Found := False;
    GotVer := 0;
    ValOff := 0;
    ValLen := 0;
    Off := 0;
    while Off + 4 <= Length(RBody) do
    begin
      Tag := ReadBE16(RBody, Off);
      TLen := ReadBE16(RBody, Off + 2);
      if Off + 4 + TLen > Length(RBody) then Break;
      if Tag = TAG_VALUE then
      begin
        ValOff := Off + 4;
        ValLen := TLen;
        Found := True;
      end
      else if (Tag = TAG_VERSION) and (TLen = 4) then
        GotVer := ReadBE32(RBody, Off + 4);
      Inc(Off, 4 + TLen);
    end;
    if not Found then raise Exception.Create('missing TAG_VALUE');

    SetString(ValStr, PAnsiChar(@RBody[ValOff]), ValLen);
    if Raw then Write(ValStr)
    else WriteLn('[pascal] ', KeySpec, ' (v', GotVer, ') = ', ValStr);
  except
    on E: Exception do
    begin
      WriteLn(StdErr, '[pascal] error: ', E.Message);
      Halt(1);
    end;
  end;
end.
