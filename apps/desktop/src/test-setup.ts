import "@testing-library/jest-dom";
import { configure } from "@testing-library/react";

// The code of the box goes through scrypt, which takes most of the usual second on a busy computer.
configure({ asyncUtilTimeout: 4000 });
