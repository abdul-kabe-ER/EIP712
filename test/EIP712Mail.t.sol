// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {EIP712Mail} from "../src/EIP712Mail.sol";

/// @notice Minimal Foundry cheatcode interface (forge-std use nahi kiya).
interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address, uint256) external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function warp(uint256) external;
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
    function addr(uint256) external returns (address);
}

contract EIP712MailTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    EIP712Mail internal mailContract;
    uint256 internal constant ALICE_PK = 0xA11CE;
    uint256 internal constant BOB_PK = 0xB0B;
    address internal alice;
    address internal bob;

    function setUp() public {
        mailContract = new EIP712Mail();
        alice = vm.addr(ALICE_PK);
        bob = vm.addr(BOB_PK);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/
    function _mail(uint256 nonce) internal view returns (EIP712Mail.Mail memory) {
        return EIP712Mail.Mail({from: alice, to: bob, contents: "Hello Bob!", nonce: nonce});
    }

    function _signMail(uint256 pk, EIP712Mail.Mail memory mail) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, mailContract.getDigest(mail));
        return abi.encodePacked(r, s, v);
    }

    function _assertTrue(bool cond, string memory what) internal pure {
        require(cond, what);
    }

    /*//////////////////////////////////////////////////////////////
                                 TESTS
    //////////////////////////////////////////////////////////////*/
    function testDomainSeparatorMatchesManualComputation() public view {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("EIP712Mail")),
                keccak256(bytes("1")),
                block.chainid,
                address(mailContract)
            )
        );
        require(mailContract.domainSeparator() == expected, "domain separator mismatch");
    }

    function testHashMailMatchesManualStructHash() public view {
        EIP712Mail.Mail memory mail = _mail(1);
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("Mail(address from,address to,string contents,uint256 nonce)"),
                alice,
                bob,
                keccak256(bytes("Hello Bob!")),
                uint256(1)
            )
        );
        require(mailContract.hashMail(mail) == expected, "struct hash mismatch");
    }

    function testDigestUsesX1901Prefix() public view {
        EIP712Mail.Mail memory mail = _mail(1);
        bytes32 expected =
            keccak256(abi.encodePacked("\x19\x01", mailContract.domainSeparator(), mailContract.hashMail(mail)));
        require(mailContract.getDigest(mail) == expected, "digest mismatch");
    }

    function testRecoverSignerAndVerify() public {
        EIP712Mail.Mail memory mail = _mail(1);
        bytes memory signature = _signMail(ALICE_PK, mail);
        require(mailContract.recoverSigner(mail, signature) == alice, "recovered signer mismatch");
        _assertTrue(mailContract.verify(mail, signature), "valid mail must verify");
    }

    function testVerifyFailsWhenContentsTampered() public {
        EIP712Mail.Mail memory mail = _mail(1);
        bytes memory signature = _signMail(ALICE_PK, mail);
        mail.contents = "Send me 100 ETH";
        _assertTrue(!mailContract.verify(mail, signature), "tampered contents must not verify");
    }

    function testVerifyFailsWhenSignedByWrongKey() public {
        EIP712Mail.Mail memory mail = _mail(1); // from = alice
        bytes memory signature = _signMail(BOB_PK, mail); // sign bob ne kiya
        _assertTrue(!mailContract.verify(mail, signature), "wrong signer must not verify");
    }

    function testSignatureInvalidOnOtherContractInstance() public {
        // Domain separator mein verifyingContract hai, is liye doosre contract
        // par wahi signature valid nahi hogi (cross-contract replay protection).
        EIP712Mail other = new EIP712Mail();
        EIP712Mail.Mail memory mail = _mail(1);
        bytes memory signature = _signMail(ALICE_PK, mail);
        _assertTrue(!other.verify(mail, signature), "signature must be bound to this contract");
    }

    function testExecuteMailRecordsAndMarksNonce() public {
        EIP712Mail.Mail memory mail = _mail(7);
        bytes memory signature = _signMail(ALICE_PK, mail);
        // Relayer (bob) submit karta hai, authority alice ke signature se hai.
        vm.prank(bob);
        mailContract.executeMail(mail, signature);
        _assertTrue(mailContract.usedNonces(alice, 7), "nonce must be marked used");
        require(
            keccak256(bytes(mailContract.lastMailContents(bob))) == keccak256(bytes("Hello Bob!")),
            "contents not recorded"
        );
    }

    function testExecuteMailReplayReverts() public {
        EIP712Mail.Mail memory mail = _mail(7);
        bytes memory signature = _signMail(ALICE_PK, mail);
        mailContract.executeMail(mail, signature);
        vm.expectRevert(EIP712Mail.EIP712Mail__NonceAlreadyUsed.selector);
        mailContract.executeMail(mail, signature);
    }

    function testExecuteMailInvalidSignatureReverts() public {
        EIP712Mail.Mail memory mail = _mail(9);
        bytes memory signature = _signMail(BOB_PK, mail);
        vm.expectRevert(EIP712Mail.EIP712Mail__InvalidSignature.selector);
        mailContract.executeMail(mail, signature);
    }
}
