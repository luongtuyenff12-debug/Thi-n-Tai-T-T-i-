// -*- coding: utf-8 -*-
// Kiem thu logic core (port legacy-cli/.../self_test.py sang JavaScript).
// Chay: node test/self-test.mjs

import assert from "node:assert/strict";
import { encodeOlm as encryptOlm, decryptOlm } from "../public/js/crypto.js";
import { extractAnswers, findCorrectInfo, readableFromStructured } from "../public/js/answers.js";
import { handleResponse } from "../public/js/data.js";

let n = 0;
function check(name, cond) {
  n += 1;
  console.log(`${cond ? "✔" : "✘"} ${name}`);
  assert.ok(cond, name);
}

// 1. Crypto round-trip (XOR base64, UTF-8 tiếng Việt + HTML)
const plain = '<div class="correctAnswer">||Đáp án: Hà Nội là thủ đô</div>';
const enc = encryptOlm(plain);
const dec = decryptOlm(enc);
check("crypto round-trip (XOR base64, UTF-8 tiếng Việt)", dec === plain);

// 2. HTML .correctAnswer
const ans2 = extractAnswers('<div class="q">Phương án đúng:<div class="correctAnswer">||B. 15</div></div>');
check("HTML .correctAnswer -> ['B. 15']", JSON.stringify(ans2) === JSON.stringify(["B. 15"]));

// 3. HTML input[data-accept]
const ans3 = extractAnswers('<p>Thủ đô Việt Nam là <input data-accept="Hà Nội"></p>');
check('HTML input[data-accept] -> ["Hà Nội"]', JSON.stringify(ans3) === JSON.stringify(["Hà Nội"]));

// 4. HTML li nối chéo (||)
const ans4 = extractAnswers("<ul><li>Paris || Pháp</li><li>Tokyo || Nhật Bản</li></ul>");
check("HTML li nối chéo (||)", !!ans4 && ans4[0].startsWith("Paris") && ans4[0].includes("Pháp"));

// 5. JSON trắc nghiệm 1 đáp án
const treeTn = {
  type: "olm-list",
  children: [{ correct: false, content: "A" }, { correct: true, content: "B" }],
};
const r5 = findCorrectInfo({ json_content: JSON.stringify(treeTn) });
check("JSON trắc nghiệm -> type 1, ans ['1'] (đáp án B)", r5[0].type === 1 && r5[0].ans[0] === "1");

// 6. JSON đúng/sai
const treeTf = { name: "true-false", children: [{ correct: true }, { correct: false }] };
const r6 = findCorrectInfo({ json_content: JSON.stringify(treeTf) });
check("JSON đúng/sai -> type 13, ans ['1','0']", r6[0].type === 13 && r6[0].ans[0] === "1" && r6[0].ans[1] === "0");

// 7. JSON điền từ (data-accept trong content)
const r7 = findCorrectInfo({ content: '<input data-accept="12" data-accept="34">' });
check("JSON điền từ -> type 4, ans ['12','34']", r7[0].type === 4 && r7[0].ans[0] === "12" && r7[0].ans[1] === "34");

// 8. handle_response: content mã hóa base64-XOR
const q8 = {
  id: "abc123",
  title: "Câu hỏi mẫu",
  content: encryptOlm('<div class="correctAnswer">||C. 2026</div>'),
};
const qs8 = handleResponse("https://olm.vn/course/get-question-of-ids", JSON.stringify({ questions: [q8] }));
check(
  "handleResponse nạp 1 câu + giải mã đáp án",
  qs8.length === 1 && qs8[0].answers[0] === "C. 2026" && qs8[0].qid === "abc123",
);

// 9. handle_response: content đã là HTML thô
const q9 = { title: "Câu thường", content: '<div class="correctAnswer">||Đáp án X</div>' };
const qs9 = handleResponse("", JSON.stringify({ questions: [q9] }));
check("handleResponse nhận content HTML thô", qs9.length === 1 && qs9[0].answers[0] === "Đáp án X");

// 10. readableFromStructured: đổi index đáp án thành chữ A/B
const labels = readableFromStructured([{ type: 1, ans: ["1"] }]);
check("readableFromStructured -> 'Chọn B (mục 2)'", labels[0] === "Chọn B (mục 2)");

console.log(`\nTất cả ${n} kiểm thử đã PASS.`);
