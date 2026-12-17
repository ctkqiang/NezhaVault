{ NezhaVault Free Pascal 极简读取示例（调用 nezha-admin，零依赖）。
  编译与用法：fpc -O2 demo/pascal/get_secret.pas -o/tmp/nzp && /tmp/nzp testing.1 [--raw] }

program GetSecret;

{$mode objfpc}{$H+}

uses
  Process, SysUtils;

var
  Raw: Boolean;
  Key, Bin, Val: string;
  I: Integer;
begin
  Raw := False;
  Key := 'testing';
  for I := 1 to ParamCount do
    if ParamStr(I) = '--raw' then Raw := True
    else if (Length(ParamStr(I)) > 0) and (ParamStr(I)[1] <> '-') then Key := ParamStr(I);

  Bin := GetEnvironmentVariable('NEZHA_ADMIN_BIN');
  if Bin = '' then Bin := 'nezha-admin';
  if not RunCommand(Bin, ['get', Key, '--raw'], Val) then
  begin
    WriteLn(StdErr, '[pascal] error: nezha-admin failed');
    Halt(1);
  end;
  if Raw then Write(Val) else WriteLn('[pascal] ', Key, ' = ', Val);
end.
