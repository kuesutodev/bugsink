"use strict";

(function () {
    function getCsrfToken() {
        const input = document.querySelector('input[name="csrfmiddlewaretoken"]');
        if (input && input.value) {
            return input.value;
        }
        const value = `; ${document.cookie}`;
        const parts = value.split("; csrftoken=");
        if (parts.length === 2) {
            return parts.pop().split(";").shift();
        }
        return "";
    }

    function bytesToBase64(bytes) {
        let binary = "";
        for (const byte of bytes) {
            binary += String.fromCharCode(byte);
        }
        return btoa(binary);
    }

    async function web3Request(url, body, fallbackMessage) {
        const response = await fetch(url, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": getCsrfToken(),
            },
            body: JSON.stringify(body),
        });
        const data = await response.json();
        if (!data.ok) {
            throw new Error(data.error || fallbackMessage);
        }
        return data;
    }

    async function signWithEvm(challengeUrl, verifyUrl, purpose, next) {
        if (!window.ethereum) {
            throw new Error("No EVM wallet found");
        }
        const accounts = await window.ethereum.request({method: "eth_requestAccounts"});
        const address = accounts[0];
        const fallback = purpose === "login" ? "Web3 login failed" : "Web3 request failed";
        const challenge = await web3Request(challengeUrl, {chain: "evm", address, purpose}, fallback);
        const signature = await window.ethereum.request({
            method: "personal_sign",
            params: [challenge.message, address],
        });
        const payload = {challenge_id: challenge.challenge_id, signature};
        if (purpose === "login") {
            payload.next = next;
        }
        return web3Request(verifyUrl, payload, fallback);
    }

    async function signWithSol(challengeUrl, verifyUrl, purpose, next) {
        const provider = window.solana;
        if (!provider) {
            throw new Error("No Solana wallet found");
        }
        const connection = await provider.connect();
        const address = connection.publicKey.toString();
        const fallback = purpose === "login" ? "Web3 login failed" : "Web3 request failed";
        const challenge = await web3Request(challengeUrl, {chain: "sol", address, purpose}, fallback);
        const encoded = new TextEncoder().encode(challenge.message);
        const signed = await provider.signMessage(encoded, "utf8");
        const payload = {
            challenge_id: challenge.challenge_id,
            signature: bytesToBase64(signed.signature),
        };
        if (purpose === "login") {
            payload.next = next;
        }
        return web3Request(verifyUrl, payload, fallback);
    }

    const loginContainer = document.getElementById("web3-login-controls");
    if (loginContainer) {
        const challengeUrl = loginContainer.dataset.challengeUrl;
        const verifyUrl = loginContainer.dataset.verifyUrl;
        const homeUrl = loginContainer.dataset.homeUrl;
        const nextUrl = loginContainer.dataset.next || "";
        const errorBox = document.getElementById("web3-login-error");

        loginContainer.querySelectorAll("[data-web3-login]").forEach((button) => {
            button.addEventListener("click", async () => {
                button.disabled = true;
                try {
                    const result = button.dataset.web3Login === "evm"
                        ? await signWithEvm(challengeUrl, verifyUrl, "login", nextUrl)
                        : await signWithSol(challengeUrl, verifyUrl, "login", nextUrl);
                    window.location = result.redirect_url || homeUrl;
                } catch (e) {
                    if (errorBox) {
                        errorBox.textContent = e.message;
                        errorBox.classList.remove("hidden");
                    }
                } finally {
                    button.disabled = false;
                }
            });
        });
    }

    const linkContainer = document.getElementById("web3-link-controls");
    if (linkContainer) {
        const challengeUrl = linkContainer.dataset.challengeUrl;
        const verifyUrl = linkContainer.dataset.verifyUrl;
        const errorBox = document.getElementById("web3-link-error");
        const successBox = document.getElementById("web3-link-success");

        linkContainer.querySelectorAll("[data-web3-link]").forEach((button) => {
            button.addEventListener("click", async () => {
                button.disabled = true;
                try {
                    if (button.dataset.web3Link === "evm") {
                        await signWithEvm(challengeUrl, verifyUrl, "link", "");
                    } else {
                        await signWithSol(challengeUrl, verifyUrl, "link", "");
                    }
                    if (successBox) {
                        successBox.textContent = "Web3 address linked. Reloading...";
                        successBox.classList.remove("hidden");
                    }
                    window.location.reload();
                } catch (e) {
                    if (errorBox) {
                        errorBox.textContent = e.message;
                        errorBox.classList.remove("hidden");
                    }
                } finally {
                    button.disabled = false;
                }
            });
        });
    }
})();
