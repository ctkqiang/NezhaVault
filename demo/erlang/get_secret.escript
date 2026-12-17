#!/usr/bin/env escript
%% -*- erlang -*-
%% NezhaVault Erlang 极简读取示例（调用 nezha-admin，零依赖）。
%% 用法：escript demo/erlang/get_secret.escript testing | testing.1 [--raw]

main(Args) ->
    Raw = lists:member("--raw", Args),
    Key = case [A || A <- Args, not lists:prefix("-", A)] of
        [K | _] -> K;
        [] -> "testing"
    end,
    Bin = case os:getenv("NEZHA_ADMIN_BIN") of
        false -> os:find_executable("nezha-admin");
        "" -> os:find_executable("nezha-admin");
        P -> P
    end,
    Port = open_port({spawn_executable, Bin},
                     [{args, ["get", Key, "--raw"]}, binary, exit_status, eof]),
    case collect(Port, <<>>) of
        {0, Val} when Raw -> ok = file:write(standard_io, Val);
        {0, Val} -> io:format("[erlang] ~s = ~s~n", [Key, Val]);
        {Code, _} ->
            io:format(standard_error, "[erlang] error: exit ~B~n", [Code]),
            halt(1)
    end.

collect(Port, Acc) ->
    receive
        {Port, {data, Chunk}} -> collect(Port, <<Acc/binary, Chunk/binary>>);
        {Port, eof} -> collect(Port, Acc);
        {Port, {exit_status, Code}} -> {Code, Acc}
    end.
