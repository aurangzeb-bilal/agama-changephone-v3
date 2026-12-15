[#ftl output_format="HTML"]
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Confirm Password
	</title></head>
<body>
	<div class="registration-container">
	  <div class="header">Confirm your password
	  </div>
	  [#if errorMessage?has_content]
	  <div role="alert" align="center" class="error">
		<p>${errorMessage}
		</p>
	  </div>
	  [/#if]
	  <div class="content">
		<p>Enter your current password to change your phone number
		</p>
		<form method="post" enctype="application/x-www-form-urlencoded" id="confirmPasswordForm">
		  <input type="hidden" id="formType" name="formType" value="confirmPasswordForm">
		  <div class="form-group">
			<label class="form-label">Current password: <span class="required">*</span></label>
			<input type="password" id="password" name="password" required="" autocomplete="current-password" placeholder="Enter your current password" class="form-control">
		  </div>
		  <div class="buttons">
			<button type="submit" class="btn btn-primary">Continue</button>
		  </div>
		</form>
	  </div>
	</div>
</body>
<style>
	body {
	  font-family: Arial, sans-serif;
	  background-color: #f8f9fa;
	  display: flex;
	  justify-content: center;
	  align-items: center;
	  height: 100vh;
	  margin: 0;
	}
	.registration-container {
	  width: 100%;
	  max-width: 600px;
	  background: white;
	  border-radius: 5px;
	  box-shadow: 0 4px 8px rgba(0, 0, 0, 0.2);
	  overflow: hidden;
	}
	.header {
	  background: #28a745;
	  padding: 15px;
	  color: white;
	  font-size: 20px;
	  font-weight: bold;
	}
	.content {
	  padding: 20px;
	}
	.form-group {
	  margin-bottom: 15px;
	}
	.form-label {
	  font-weight: bold;
	  display: block;
	  margin-bottom: 5px;
	}
	.form-control {
	  width: 95%;
	  padding: 10px;
	  font-size: 14px;
	  border: 1px solid #ced4da;
	  border-radius: 5px;
	}
	.required {
	  color: red;
	}
	.error {
	  font-weight: bold;
	  color: red;
	}
	.btn {
	  padding: 10px 15px;
	  font-size: 16px;
	  border: none;
	  border-radius: 5px;
	  cursor: pointer;
	}
	.btn-primary {
	  background-color: #007bff;
	  color: white;
	}
  </style>
</html>
