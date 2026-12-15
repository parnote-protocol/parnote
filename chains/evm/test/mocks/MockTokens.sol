// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @notice Test-only ERC-20 with EIP-2612 permit. `mode` selects deviant behaviours for
/// the router's token checks: 0 standard, 1 void return (USDT-style), 2 fee on transfer
/// (1% burned), 3 returns false, 4 returns 2 (non-canonical bool), 5 returns 1 byte,
/// 6 calls `hookTarget` with `hookData` during transferFrom and records the result, 7 sender
/// balance drops by amount + 1 (decreasing balance), 8 balanceOf reverts.
contract MockToken {
    string public constant name = "Mock Token";
    string public constant version = "1";
    uint8 public immutable decimals;
    bytes32 public constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    mapping(address => uint256) public balanceOfMap;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;
    uint256 public mode;
    address public hookTarget;
    bytes public hookData;
    bool public hookOk;
    bytes public hookRet;

    constructor(uint8 decimals_) {
        decimals = decimals_;
    }

    function setMode(uint256 m) external {
        mode = m;
    }

    function setHook(address target, bytes calldata data) external {
        hookTarget = target;
        hookData = data;
    }

    function balanceOf(address a) external view returns (uint256) {
        require(mode != 8, "balanceOf disabled");
        return balanceOfMap[a];
    }

    function mint(address to, uint256 amount) external {
        balanceOfMap[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(this)
            )
        );
    }

    function permitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator(),
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline))
            )
        );
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        require(deadline >= block.timestamp, "permit expired");
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator(),
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner]++, deadline))
            )
        );
        address rec = ecrecover(digest, v, r, s);
        require(rec != address(0) && rec == owner, "permit invalid");
        allowance[owner][spender] = value;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOfMap[msg.sender] >= amount, "balance");
        balanceOfMap[msg.sender] -= amount;
        balanceOfMap[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        uint256 m = mode;
        if (m == 6 && hookTarget != address(0)) {
            (hookOk, hookRet) = hookTarget.call(hookData);
        }
        uint256 debit = m == 7 ? amount + 1 : amount;
        require(balanceOfMap[from] >= debit, "balance");
        balanceOfMap[from] -= debit;
        balanceOfMap[to] += m == 2 ? amount - amount / 100 : amount;
        if (m == 1) {
            assembly {
                return(0, 0)
            }
        }
        if (m == 3) {
            assembly {
                mstore(0, 0)
                return(0, 32)
            }
        }
        if (m == 4) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (m == 5) {
            assembly {
                mstore(0, shl(248, 1))
                return(0, 1)
            }
        }
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}

/// @notice Accepts no native value (reverts) unless `accept` is set; can re-enter a target.
contract NativeSink {
    bool public accept;
    address public target;
    bytes public data;

    function setAccept(bool a) external {
        accept = a;
    }

    function setReenter(address t, bytes calldata d) external {
        target = t;
        data = d;
    }

    receive() external payable {
        if (target != address(0)) {
            (bool ok, bytes memory ret) = target.call(data);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        require(accept, "no native");
    }
}

/// @notice Sends native value with SELFDESTRUCT (EIP-6780: only the transfer happens).
contract ForceSender {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}
