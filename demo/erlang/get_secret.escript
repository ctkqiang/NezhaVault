#!/usr/bin/env escript
%% -*- erlang -*-
%% NezhaVault 零依赖 Erlang/OTP 原始二进制帧客户端示例。
%% 仅使用 OTP 标准库（gen_tcp {local, Path} + crypto:strong_rand_bytes），内置 SM3 与 HMAC-SM3。
%%
%% 用法：
%%   escript demo/erlang/get_secret.escript testing
%%   escript demo/erlang/get_secret.escript testing.1
%%   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> escript demo/erlang/get_secret.escript prod_api.1 --raw

-define(REQ_MAGIC, 16#4E5A5631).
-define(RESP_MAGIC, 16#4E5A5231).
-define(OP_SECRET_GET, 16#11).
-define(TAG_NAME, 16#0001).
-define(TAG_VALUE, 16#0002).
-define(TAG_VERSION, 16#0003).
-define(FLAG_EXPLICIT, 16#0001).
-define(M32, 16#FFFFFFFF).

main(Args) ->
    Raw = lists:member("--raw", Args),
    KeySpec = case [A || A <- Args, not lists:prefix("-", A)] of
        [K | _] -> K;
        [] -> "testing"
    end,
    try
        Cfg = load_config(),
        {Val, Ver} = get_secret(KeySpec, Cfg),
        case Raw of
            true ->
                ok = file:write(standard_io, Val);
            false ->
                io:format("[erlang] ~s (v~B) = ~s~n", [KeySpec, Ver, Val])
        end
    catch
        _:Reason ->
            io:format(standard_error, "[erlang] error: ~p~n", [Reason]),
            halt(1)
    end.

%% --- SM3 & HMAC-SM3 ---
rotl(X, N) ->
    S = N band 31,
    V = X band ?M32,
    (((V bsl S) band ?M32) bor (V bsr (32 - S))) band ?M32.

p0(X) -> (X bxor rotl(X, 9) bxor rotl(X, 17)) band ?M32.
p1(X) -> (X bxor rotl(X, 15) bxor rotl(X, 23)) band ?M32.

sm3(Data) ->
    BitLen = byte_size(Data) * 8,
    PadBytes = ((56 - ((byte_size(Data) + 1) rem 64)) + 64) rem 64,
    Msg = <<Data/binary, 16#80, 0:(PadBytes * 8), BitLen:64/big-unsigned>>,
    IV = {16#7380166f, 16#4914b2b9, 16#172442d7, 16#da8a0600,
          16#a96f30bc, 16#163138aa, 16#e38dee4d, 16#b0fb0e4e},
    {H0, H1, H2, H3, H4, H5, H6, H7} = sm3_blocks(Msg, IV),
    <<H0:32/big, H1:32/big, H2:32/big, H3:32/big,
      H4:32/big, H5:32/big, H6:32/big, H7:32/big>>.

sm3_blocks(<<>>, H) ->
    H;
sm3_blocks(<<Block:64/binary, Rest/binary>>, H) ->
    W0 = [Word || <<Word:32/big-unsigned>> <= Block],
    W = expand_w(16, list_to_tuple(W0)),
    H1 = compress(0, H, W),
    sm3_blocks(Rest, xor_state(H, H1)).

expand_w(68, WT) ->
    WT;
expand_w(J, WT) ->
    V = (p1((element(J - 15, WT) bxor element(J - 8, WT) bxor rotl(element(J - 2, WT), 15)) band ?M32)
         bxor rotl(element(J - 12, WT), 7) bxor element(J - 5, WT)) band ?M32,
    expand_w(J + 1, erlang:append_element(WT, V)).

compress(64, State, _W) ->
    State;
compress(J, {A, B, C, D, E, F, G, H}, W) ->
    TJ = if J < 16 -> 16#79cc4519; true -> 16#7a879d8a end,
    SS1 = rotl((rotl(A, 12) + E + rotl(TJ, J)) band ?M32, 7),
    SS2 = (SS1 bxor rotl(A, 12)) band ?M32,
    FF = if J < 16 -> (A bxor B bxor C) band ?M32;
            true -> ((A band B) bor (A band C) bor (B band C)) band ?M32
         end,
    GG = if J < 16 -> (E bxor F bxor G) band ?M32;
            true -> ((E band F) bor ((bnot E band ?M32) band G)) band ?M32
         end,
    WJ = element(J + 1, W),
    WJp = (WJ bxor element(J + 5, W)) band ?M32,
    TT1 = (FF + D + SS2 + WJp) band ?M32,
    TT2 = (GG + H + SS1 + WJ) band ?M32,
    compress(J + 1, {TT1, A, rotl(B, 9), C, p0(TT2), E, rotl(F, 19), G}, W).

xor_state({A0,B0,C0,D0,E0,F0,G0,H0}, {A1,B1,C1,D1,E1,F1,G1,H1}) ->
    {(A0 bxor A1) band ?M32, (B0 bxor B1) band ?M32, (C0 bxor C1) band ?M32, (D0 bxor D1) band ?M32,
     (E0 bxor E1) band ?M32, (F0 bxor F1) band ?M32, (G0 bxor G1) band ?M32, (H0 bxor H1) band ?M32}.

hmac_sm3(Key, Data) ->
    K0 = if byte_size(Key) > 64 -> sm3(Key); true -> Key end,
    Pad = 64 - byte_size(K0),
    K = <<K0/binary, 0:(Pad * 8)>>,
    Ipad = << <<(B bxor 16#36)>> || <<B>> <= K >>,
    Opad = << <<(B bxor 16#5c)>> || <<B>> <= K >>,
    sm3(<<Opad/binary, (sm3(<<Ipad/binary, Data/binary>>))/binary>>).

hex_decode(Hex) ->
    << <<(list_to_integer([A, B], 16)):8>> || <<A, B>> <= list_to_binary(Hex) >>.

load_env_file(Path) ->
    case file:read_file(Path) of
        {ok, Bin} ->
            Lines = string:split(binary_to_list(Bin), "\n", all),
            lists:foldl(fun(Raw, Acc) ->
                L0 = string:trim(Raw),
                L1 = case lists:prefix("export ", L0) of
                    true -> string:trim(lists:nthtail(7, L0));
                    false -> L0
                end,
                case L1 of
                    "" -> Acc;
                    [$# | _] -> Acc;
                    _ ->
                        case string:split(L1, "=", leading) of
                            [K, V] ->
                                V1 = string:trim(string:trim(V), both, "\"'"),
                                Acc#{string:trim(K) => V1};
                            _ -> Acc
                        end
                end
            end, #{}, Lines);
        _ ->
            #{}
    end.

pick_cfg(Key, FileCfg, Fallback) ->
    case os:getenv(Key) of
        false -> maps:get(Key, FileCfg, Fallback);
        "" -> maps:get(Key, FileCfg, Fallback);
        Val -> Val
    end.

load_config() ->
    Home = case os:getenv("HOME") of false -> ""; H -> H end,
    EnvPath = case os:getenv("NEZHA_ENV") of
        false -> Home ++ "/.nezha/admin.env";
        "" -> Home ++ "/.nezha/admin.env";
        P -> P
    end,
    FC = load_env_file(EnvPath),
    Sock = pick_cfg("NEZHA_SOCKET", FC, Home ++ "/.nezha/nezha.sock"),
    Dev = pick_cfg("NEZHA_DEV_ID", FC, ""),
    CapId = pick_cfg("NEZHA_CAP_ID", FC, pick_cfg("NEZHA_ADMIN_ID", FC, "")),
    CapKeyHex = pick_cfg("NEZHA_CAP_KEY", FC, pick_cfg("NEZHA_ADMIN_KEY", FC, "")),
    case CapId =:= "" orelse CapKeyHex =:= "" of
        true -> throw(missing_credentials);
        false -> ok
    end,
    {AuthType, Principal} = case Dev of
        "" -> {1, <<"admin">>};
        _ -> {2, list_to_binary(Dev)}
    end,
    #{socket => Sock, auth_type => AuthType, principal => Principal,
      cap_id => list_to_binary(CapId), cap_key => hex_decode(CapKeyHex)}.

parse_key_version(Spec) ->
    case string:find(Spec, ".", trailing) of
        nomatch -> {Spec, none};
        "." ++ Suffix ->
            Name = lists:sublist(Spec, length(Spec) - length(Suffix) - 1),
            VStr = case Suffix of [$v | R] -> R; _ -> Suffix end,
            Ver = list_to_integer(VStr),
            if Name =:= "" orelse Ver =< 0 -> throw({invalid_key_version, Spec});
               true -> {Name, Ver}
            end
    end.

tlv(Tag, Val) ->
    <<Tag:16/big, (byte_size(Val)):16/big, Val/binary>>.

parse_tlvs(<<>>, Val, Ver) ->
    {Val, Ver};
parse_tlvs(<<Tag:16/big, Len:16/big, Slice:Len/binary, Rest/binary>>, Val, Ver) ->
    case Tag of
        ?TAG_VALUE -> parse_tlvs(Rest, Slice, Ver);
        ?TAG_VERSION when Len =:= 4 ->
            <<V:32/big>> = Slice,
            parse_tlvs(Rest, Val, V);
        _ -> parse_tlvs(Rest, Val, Ver)
    end.

get_secret(KeySpec, #{socket := SockPath, auth_type := AuthType,
                      principal := Principal, cap_id := CapId, cap_key := CapKey}) ->
    {Name, VerOpt} = parse_key_version(KeySpec),
    NameBin = list_to_binary(Name),
    {Flags, Body} = case VerOpt of
        none -> {0, tlv(?TAG_NAME, NameBin)};
        Ver -> {?FLAG_EXPLICIT, <<(tlv(?TAG_NAME, NameBin))/binary, (tlv(?TAG_VERSION, <<Ver:32/big>>))/binary>>}
    end,
    AuthLen = 40 + byte_size(Principal) + byte_size(CapId),
    Now = erlang:system_time(second),
    Nonce = crypto:strong_rand_bytes(16),
    Hdr = <<?REQ_MAGIC:32/big, 1:8, ?OP_SECRET_GET:8, Flags:16/big,
            (byte_size(Body)):32/big, AuthLen:32/big, 1:64/big, Now:64/big, Nonce/binary>>,
    Prefix = <<AuthType:8, 1:8, (byte_size(Principal)):16/big, (byte_size(CapId)):16/big, 0:16/big>>,
    Mac = hmac_sm3(CapKey, <<Hdr/binary, Prefix/binary, Principal/binary, CapId/binary, Body/binary>>),
    Frame = <<Hdr/binary, Prefix/binary, Mac/binary, Principal/binary, CapId/binary, Body/binary>>,

    {ok, Sock} = gen_tcp:connect({local, SockPath}, 0, [binary, {active, false}], 5000),
    try
        ok = gen_tcp:send(Sock, Frame),
        {ok, <<Magic:32/big, _Proto:8, Status:8, _RF:16, BLen:32/big, _Resv:32, _Rid:64, _ASeq:64>>} =
            gen_tcp:recv(Sock, 32, 5000),
        if Magic =/= ?RESP_MAGIC -> throw(bad_response_magic);
           Status =/= 0 -> throw({vault_error, Status});
           true -> ok
        end,
        {ok, RBody} = gen_tcp:recv(Sock, BLen, 5000),
        case parse_tlvs(RBody, undefined, 0) of
            {undefined, _} -> throw(missing_value);
            Res -> Res
        end
    after
        gen_tcp:close(Sock)
    end.
