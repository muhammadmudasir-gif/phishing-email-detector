module.exports = async ({ $, $$, click, type, test, assert }) => {
  await test("page loads with empty state", async () => {
    assert.ok($("#empty") && !$("#empty").hidden);
    assert.ok($("#result").hidden);
  });
  await test("phishing sample -> PHISHING, score 100, reasons + flagged links", async () => {
    click($('[data-sample="phish"]'));
    assert.strictEqual($("#verdict").textContent, "PHISHING");
    assert.ok($("#score").textContent.includes("100"));
    assert.ok($$("#reasons li").length >= 8);
    assert.ok($$("#links li.bad").length >= 1);
    assert.strictEqual($("#bar").style.width, "100%");
  });
  await test("legit sample -> LIKELY SAFE, score 0", async () => {
    click($('[data-sample="legit"]'));
    assert.strictEqual($("#verdict").textContent, "LIKELY SAFE");
    assert.ok($("#score").textContent.includes(" 0 "));
    assert.ok($("#reasons").textContent.includes("No red flags"));
  });
  await test("prize scam -> SUSPICIOUS", async () => {
    click($('[data-sample="scam"]'));
    assert.strictEqual($("#verdict").textContent, "SUSPICIOUS");
  });
  await test("empty input shows a prompt, not a crash", async () => {
    type($("#input"), ""); click($("#run"));
    assert.ok(!$("#empty").hidden);
    assert.ok($("#empty").textContent.toLowerCase().includes("paste"));
  });
  await test("clear resets the form", async () => {
    click($('[data-sample="phish"]')); click($("#clear"));
    assert.strictEqual($("#input").value, "");
    assert.ok($("#result").hidden);
  });
  await test("HTML in input is escaped (no XSS)", async () => {
    type($("#input"), 'From: x@y.com\nSubject: t\n\n<img src=x onerror=alert(1)> http://a.example/<script>alert(1)</script>');
    click($("#run"));
    assert.strictEqual($$("#links img, #reasons img, #links script").length, 0);
  });
  await test("plain pasted text (no headers) works", async () => {
    type($("#input"), "Urgent! Verify your account immediately at http://10.1.1.1/login");
    click($("#run"));
    assert.ok(["SUSPICIOUS", "PHISHING"].includes($("#verdict").textContent));
  });
};
