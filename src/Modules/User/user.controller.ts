import { Router } from "express";
import { authentication } from "../../Middlewares/authentication.middleware";
import { TokenTypeEnum } from "../../Utils/security/token";
import { RoleEnum } from "../../DB/models/user.model";
import userService from "./user.service";
import { validation } from "../../Middlewares/validation.middleware";
import { logoutSchema } from "./user.validation";

const router: Router = Router();

router.get(
  "/profile",
  authentication(TokenTypeEnum.ACCESS, [RoleEnum.USER]),
  userService.getProfile
);

router.post(
  "/logout",
  validation(logoutSchema), 
  authentication(TokenTypeEnum.ACCESS, [RoleEnum.USER]),
  userService.logout
);

export default router;

